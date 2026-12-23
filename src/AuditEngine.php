<?php
declare(strict_types=1);

namespace JwtJwksAuditor;

final class AuditEngine
{
    public static function extractArtifacts(string $content, string $filename = ''): array
    {
        $tokens = [];
        $jwksJson = '';
        $pemKey = '';
        $detectedFormat = 'text';

        $trimmed = trim($content);
        $lowerName = strtolower($filename);

        if (str_contains($trimmed, '-----BEGIN PUBLIC KEY-----') || str_contains($trimmed, '-----BEGIN CERTIFICATE-----')) {
            if (preg_match('/-----BEGIN (?:PUBLIC KEY|CERTIFICATE)-----[\s\S]+?-----END (?:PUBLIC KEY|CERTIFICATE)-----/', $trimmed, $m)) {
                $pemKey = trim($m[0]);
                $detectedFormat = 'pem';
            }
        }

        if ($trimmed !== '' && ($trimmed[0] === '{' || $trimmed[0] === '[')) {
            $decoded = json_decode($trimmed, true);
            if (is_array($decoded)) {
                if (isset($decoded['keys']) && is_array($decoded['keys'])) {
                    $jwksJson = json_encode($decoded, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: $trimmed;
                    $detectedFormat = 'jwks';
                } elseif (isset($decoded['kty']) && is_string($decoded['kty'])) {
                    $jwksJson = json_encode(['keys' => [$decoded]], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: $trimmed;
                    $detectedFormat = 'jwk';
                } elseif (isset($decoded['log']['entries']) && is_array($decoded['log']['entries'])) {
                    $detectedFormat = 'har';
                } elseif (str_ends_with($lowerName, '.har')) {
                    $detectedFormat = 'har';
                } else {
                    $detectedFormat = 'json';
                }
            }
        } elseif (str_ends_with($lowerName, '.http') || str_contains($trimmed, 'Authorization: Bearer')) {
            $detectedFormat = 'http';
        }

        if (preg_match_all('/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/', $content, $matches)) {
            $seen = [];
            foreach ($matches[0] as $candidate) {
                if (!isset($seen[$candidate])) {
                    $seen[$candidate] = true;
                    $tokens[] = $candidate;
                }
            }
        }

        return [
            'filename' => $filename,
            'detectedFormat' => $detectedFormat,
            'tokens' => $tokens,
            'jwksJson' => $jwksJson,
            'pemKey' => $pemKey,
        ];
    }

    public static function audit(array $input): array
    {
        $rawToken = trim((string)($input['token'] ?? ''));
        $rawToken = preg_replace('/^Bearer\s+/i', '', $rawToken) ?? $rawToken;
        $jwksText = trim((string)($input['jwks'] ?? ''));
        $pemKey = trim((string)($input['pem'] ?? ''));
        $hmacSecret = (string)($input['hmacSecret'] ?? '');
        $expectedIss = trim((string)($input['expectedIss'] ?? ''));
        $expectedAud = trim((string)($input['expectedAud'] ?? ''));
        $clockSkewSec = max(0, min(600, (int)($input['clockSkewSec'] ?? 60)));
        $now = isset($input['now']) ? (int)$input['now'] : time();

        if ($rawToken === '') {
            throw new \InvalidArgumentException('A JWT token is required for auditing.');
        }

        $parts = explode('.', $rawToken);
        if (count($parts) !== 3) {
            throw new \InvalidArgumentException('Invalid JWT structure: expected 3 dot-separated segments (header.payload.signature).');
        }

        [$headerB64, $payloadB64, $sigB64] = $parts;
        $headerJson = CryptoDer::base64UrlDecode($headerB64);
        $payloadJson = CryptoDer::base64UrlDecode($payloadB64);

        $header = json_decode($headerJson, true);
        $payload = json_decode($payloadJson, true);
        if (!is_array($header) || !is_array($payload)) {
            throw new \InvalidArgumentException('JWT header or payload is not valid JSON.');
        }

        $alg = (string)($header['alg'] ?? '');
        $kid = isset($header['kid']) ? (string)$header['kid'] : '';
        $typ = isset($header['typ']) ? (string)$header['typ'] : '';
        $tokenBytes = strlen($rawToken);

        $findings = [];
        $addFinding = static function (
            string $id,
            string $severity,
            string $title,
            string $detail,
            string $remediation
        ) use (&$findings): void {
            $findings[] = [
                'id' => $id,
                'severity' => $severity,
                'title' => $title,
                'detail' => $detail,
                'remediation' => $remediation,
            ];
        };

        $jwksKeys = [];
        $jwksError = null;
        if ($jwksText !== '') {
            $parsedJwks = json_decode($jwksText, true);
            if (!is_array($parsedJwks)) {
                $jwksError = 'JWKS payload is not valid JSON.';
            } elseif (isset($parsedJwks['keys']) && is_array($parsedJwks['keys'])) {
                $jwksKeys = $parsedJwks['keys'];
            } elseif (isset($parsedJwks['kty'])) {
                $jwksKeys = [$parsedJwks];
            } else {
                $jwksError = 'JWKS JSON must contain a "keys" array or a single JWK object.';
            }
        }

        if ($jwksError !== null) {
            $addFinding('JWKS_PARSE_ERROR', 'HIGH', 'Invalid JWKS JSON input', $jwksError, 'Provide a valid RFC 7517 JWKS document containing a top-level "keys" array.');
        }

        $sigStatus = 'UNVERIFIED';
        $sigMessage = 'No matching verification key (JWKS, PEM, or HMAC secret) was supplied.';
        $matchedKeySummary = null;
        $signingInput = $headerB64 . '.' . $payloadB64;

        $algLower = strtolower($alg);
        if ($alg === '' || $algLower === 'none') {
            $sigStatus = 'INVALID';
            $sigMessage = 'Unsigned token ("alg": "none") bypasses cryptographic integrity checks.';
            $addFinding(
                'ALG_NONE_BYPASS',
                'CRITICAL',
                'Unsigned token accepts alg:none bypass',
                'The JWT header declares alg="' . ($alg === '' ? 'missing' : $alg) . '" with no cryptographic signature. Vulnerable verifiers can accept arbitrary forged claims.',
                'Reject "none" unconditionally and enforce an explicit allowlist of expected asymmetric algorithms (for example RS256 or ES256) in your verifier.'
            );
        } elseif (in_array($alg, ['HS256', 'HS384', 'HS512'], true)) {
            $hashAlg = match ($alg) {
                'HS256' => 'sha256',
                'HS384' => 'sha384',
                'HS512' => 'sha512',
            };
            if ($pemKey !== '' || !empty($jwksKeys)) {
                $addFinding(
                    'ALG_CONFUSION_RISK',
                    'CRITICAL',
                    'Symmetric HS* token paired with asymmetric public key',
                    "The token declares {$alg} while an asymmetric PEM/JWKS key is configured. Attackers exploit this by signing an HS256 token using the server's public PEM bytes as the HMAC secret.",
                    'Never derive the verification algorithm from the untrusted JWT header. Pin the expected algorithm in server configuration.'
                );
            }
            if ($hmacSecret !== '') {
                $expectedSig = hash_hmac($hashAlg, $signingInput, $hmacSecret, true);
                $providedSig = $sigB64 === '' ? '' : CryptoDer::base64UrlDecode($sigB64);
                if (hash_equals($expectedSig, $providedSig)) {
                    $sigStatus = 'VALID';
                    $sigMessage = "Verified {$alg} HMAC signature using the supplied shared secret.";
                    $matchedKeySummary = ['type' => 'HMAC', 'bits' => strlen($hmacSecret) * 8];
                } else {
                    $sigStatus = 'INVALID';
                    $sigMessage = "HMAC {$alg} signature mismatch against the supplied shared secret.";
                    $addFinding(
                        'SIG_MISMATCH',
                        'CRITICAL',
                        'Cryptographic signature verification failed',
                        "Computed {$alg} digest does not match the token signature segment. The token was either tampered with or signed with a different secret.",
                        'Verify that the issuing service and verifier share the same secret version and reject this token.'
                    );
                }
                if (strlen($hmacSecret) < 32) {
                    $addFinding(
                        'WEAK_HMAC_SECRET',
                        'HIGH',
                        'Weak HMAC signing secret (< 256 bits)',
                        'The supplied HMAC secret is only ' . strlen($hmacSecret) . ' bytes (' . (strlen($hmacSecret) * 8) . ' bits), making offline brute-force attacks feasible.',
                        'Rotate to a cryptographically random secret of at least 32 bytes (256 bits) or migrate to asymmetric ES256/RS256.'
                    );
                }
            }
        } elseif (in_array($alg, ['RS256', 'RS384', 'RS512', 'ES256', 'ES384'], true)) {
            $candidatePem = '';
            $matchedJwk = null;

            if (!empty($jwksKeys)) {
                if ($kid !== '') {
                    foreach ($jwksKeys as $jwk) {
                        if (is_array($jwk) && isset($jwk['kid']) && (string)$jwk['kid'] === $kid) {
                            $matchedJwk = $jwk;
                            break;
                        }
                    }
                    if ($matchedJwk === null) {
                        $sigStatus = 'INVALID';
                        $sigMessage = "Key ID kid=\"{$kid}\" was not found in the supplied JWKS keyset.";
                        $addFinding(
                            'KID_NOT_FOUND',
                            'HIGH',
                            'Token kid not found in JWKS keyset',
                            "The header specifies kid=\"{$kid}\", which does not match any key in the uploaded JWKS (" . count($jwksKeys) . ' keys). This typically indicates a stale JWKS cache or uncoordinated key rotation.',
                            'Refresh the JWKS cache on unknown kid (with rate limiting) and keep retired signing keys published during the maximum token TTL overlap window.'
                        );
                    }
                } elseif (count($jwksKeys) === 1 && is_array($jwksKeys[0])) {
                    $matchedJwk = $jwksKeys[0];
                    $addFinding(
                        'MISSING_KID',
                        'MEDIUM',
                        'Missing kid header on asymmetric token',
                        'The token omits the Key ID ("kid") header. Verification only succeeded by falling back to the sole key in the JWKS, which will break during key rotation.',
                        'Include a stable "kid" header on every signed JWT so verifiers can select the exact key during zero-downtime rotation.'
                    );
                } else {
                    $addFinding(
                        'MISSING_KID_MULTI_KEY',
                        'HIGH',
                        'Missing kid header with multi-key JWKS',
                        'The JWKS contains ' . count($jwksKeys) . ' keys, but the JWT header omits "kid", preventing deterministic key lookup.',
                        'Emit a matching "kid" in the JWT header from your identity provider.'
                    );
                }

                if ($matchedJwk !== null) {
                    try {
                        $kty = strtoupper((string)($matchedJwk['kty'] ?? ''));
                        if ($kty === 'RSA' && isset($matchedJwk['n'], $matchedJwk['e'])) {
                            $candidatePem = CryptoDer::rsaJwkToPem((string)$matchedJwk['n'], (string)$matchedJwk['e']);
                        } elseif ($kty === 'EC' && isset($matchedJwk['crv'], $matchedJwk['x'], $matchedJwk['y'])) {
                            $candidatePem = CryptoDer::ecJwkToPem((string)$matchedJwk['crv'], (string)$matchedJwk['x'], (string)$matchedJwk['y']);
                        } else {
                            $addFinding('UNSUPPORTED_JWK', 'HIGH', 'Unsupported JWK key type', "Matched JWK uses unsupported kty=\"{$kty}\" or missing parameters.", 'Use RSA (n, e) or EC (P-256/P-384 x, y) public JWKs.');
                        }

                        if (isset($matchedJwk['alg']) && (string)$matchedJwk['alg'] !== '' && (string)$matchedJwk['alg'] !== $alg) {
                            $addFinding(
                                'JWK_ALG_MISMATCH',
                                'HIGH',
                                'JWK algorithm does not match token header',
                                "Matched JWK declares alg=\"{$matchedJwk['alg']}\" while the JWT header declares alg=\"{$alg}\".",
                                'Ensure the token signing algorithm matches the published JWK alg constraint.'
                            );
                        }
                        if (isset($matchedJwk['use']) && (string)$matchedJwk['use'] !== 'sig') {
                            $addFinding(
                                'JWK_USE_INVALID',
                                'MEDIUM',
                                'JWK use parameter is not "sig"',
                                "Matched JWK has use=\"{$matchedJwk['use']}\" instead of \"sig\".",
                                'Only use keys marked with use="sig" for JWS signature verification.'
                            );
                        }
                    } catch (\Throwable $e) {
                        $addFinding('JWK_CONVERT_ERROR', 'HIGH', 'Failed to convert JWK to PEM', $e->getMessage(), 'Check that the JWK Base64URL coordinates or modulus/exponent are intact.');
                    }
                }
            } elseif ($pemKey !== '') {
                $candidatePem = $pemKey;
            }

            if ($candidatePem !== '') {
                $pubKey = openssl_pkey_get_public($candidatePem);
                if ($pubKey === false) {
                    $sigStatus = 'INVALID';
                    $sigMessage = 'Failed to load public key via OpenSSL.';
                    $addFinding('PEM_INVALID', 'HIGH', 'Invalid PEM public key', 'OpenSSL could not parse the supplied PEM key.', 'Provide a valid SPKI -----BEGIN PUBLIC KEY----- or X.509 certificate.');
                } else {
                    $details = openssl_pkey_get_details($pubKey) ?: [];
                    $bits = (int)($details['bits'] ?? 0);
                    $keyType = match ($details['type'] ?? -1) {
                        OPENSSL_KEYTYPE_RSA => 'RSA',
                        OPENSSL_KEYTYPE_EC => 'EC',
                        default => 'UNKNOWN',
                    };
                    $matchedKeySummary = [
                        'type' => $keyType,
                        'bits' => $bits,
                        'kid' => $kid !== '' ? $kid : ($matchedJwk['kid'] ?? null),
                        'source' => $matchedJwk !== null ? 'JWKS' : 'PEM',
                    ];

                    if ($keyType === 'RSA' && $bits > 0 && $bits < 2048) {
                        $addFinding(
                            'WEAK_RSA_KEY',
                            'HIGH',
                            "Weak RSA key size ({$bits} bits)",
                            "The verification RSA key is {$bits} bits, below the RFC 8725 / NIST minimum of 2048 bits.",
                            'Rotate to at least RSA-2048 or ECDSA P-256 (ES256).'
                        );
                    }

                    $opensslAlg = match ($alg) {
                        'RS256', 'ES256' => OPENSSL_ALGO_SHA256,
                        'RS384', 'ES384' => OPENSSL_ALGO_SHA384,
                        'RS512' => OPENSSL_ALGO_SHA512,
                    };

                    try {
                        $sigBytes = CryptoDer::base64UrlDecode($sigB64);
                        if (str_starts_with($alg, 'ES')) {
                            $partLen = $alg === 'ES256' ? 32 : 48;
                            $sigBytes = CryptoDer::jwsEcdsaToDer($sigBytes, $partLen);
                        }
                        $ok = openssl_verify($signingInput, $sigBytes, $pubKey, $opensslAlg);
                        if ($ok === 1) {
                            $sigStatus = 'VALID';
                            $sigMessage = "Cryptographically verified {$alg} signature using {$keyType}-{$bits} key" . ($matchedKeySummary['kid'] ? " (kid: {$matchedKeySummary['kid']})" : '') . '.';
                        } else {
                            $sigStatus = 'INVALID';
                            $sigMessage = "OpenSSL rejected the {$alg} signature against the matched {$keyType}-{$bits} key.";
                            $addFinding(
                                'SIG_MISMATCH',
                                'CRITICAL',
                                'Cryptographic signature verification failed',
                                "OpenSSL rejected the {$alg} signature. The header/payload may have been altered or signed by a different private key.",
                                'Reject the token immediately and inspect the issuing key rotation state.'
                            );
                        }
                    } catch (\Throwable $e) {
                        $sigStatus = 'INVALID';
                        $sigMessage = 'Malformed signature bytes: ' . $e->getMessage();
                        $addFinding('SIG_MALFORMED', 'CRITICAL', 'Malformed signature segment', $e->getMessage(), 'Ensure the token signature segment is complete and properly Base64URL encoded.');
                    }
                }
            }
        } else {
            $addFinding('UNSUPPORTED_ALG', 'MEDIUM', "Unsupported algorithm \"{$alg}\"", "Algorithm {$alg} is outside standard HS256/384/512, RS256/384/512, and ES256/384 verification.", 'Standardize on ES256 or RS256 for asymmetric tokens.');
        }

        foreach (['jku', 'x5u', 'jwk'] as $dangerHeader) {
            if (array_key_exists($dangerHeader, $header)) {
                $addFinding(
                    'HEADER_INJECTION_' . strtoupper($dangerHeader),
                    'CRITICAL',
                    "Dangerous embedded key header \"{$dangerHeader}\" present",
                    "The JWT header includes \"{$dangerHeader}\". Verifiers that trust inline keys or arbitrary remote URLs allow attackers to self-sign arbitrary tokens (SSRF / key-injection).",
                    "Ignore \"{$dangerHeader}\" headers completely and resolve keys exclusively from a pinned, trusted JWKS endpoint."
                );
            }
        }
        if (isset($header['crit']) && is_array($header['crit']) && !empty($header['crit'])) {
            $addFinding(
                'CRIT_HEADER_PRESENT',
                'MEDIUM',
                'Critical ("crit") header extensions declared',
                'Header requires critical extensions: ' . implode(', ', array_map('strval', $header['crit'])) . '.',
                'Ensure your verifier explicitly understands and enforces every extension listed in "crit", or reject the token per RFC 7515.'
            );
        }

        $exp = isset($payload['exp']) && is_numeric($payload['exp']) ? (int)$payload['exp'] : null;
        $nbf = isset($payload['nbf']) && is_numeric($payload['nbf']) ? (int)$payload['nbf'] : null;
        $iat = isset($payload['iat']) && is_numeric($payload['iat']) ? (int)$payload['iat'] : null;

        $timeAudit = [
            'now' => $now,
            'clockSkewSec' => $clockSkewSec,
            'exp' => $exp,
            'nbf' => $nbf,
            'iat' => $iat,
            'ttlSec' => ($exp !== null && $iat !== null) ? ($exp - $iat) : null,
            'remainingSec' => $exp !== null ? ($exp - $now) : null,
            'status' => 'VALID',
        ];

        if ($exp === null) {
            $timeAudit['status'] = 'MISSING_EXP';
            $addFinding(
                'MISSING_EXP',
                'HIGH',
                'Token has no expiration ("exp") claim',
                'Without an "exp" claim, a leaked token remains valid indefinitely until signing keys are rotated.',
                'Set a short "exp" lifetime (5 to 15 minutes for access tokens) and use rotating refresh tokens.'
            );
        } else {
            if ($now > $exp + $clockSkewSec) {
                $timeAudit['status'] = 'EXPIRED';
                $expiredAgo = $now - $exp;
                $addFinding(
                    'TOKEN_EXPIRED',
                    'HIGH',
                    'Token is expired',
                    'Token expired ' . self::formatDuration($expiredAgo) . ' ago (exp=' . gmdate('Y-m-d H:i:s', $exp) . ' UTC, skew allowance ' . $clockSkewSec . 's).',
                    'Reject expired tokens at the API gateway and trigger a silent refresh flow on the client.'
                );
            }
            if ($iat !== null) {
                $ttl = $exp - $iat;
                if ($ttl > 86400) {
                    $addFinding(
                        'EXCESSIVE_TTL',
                        'MEDIUM',
                        'Long-lived access token (' . self::formatDuration($ttl) . ')',
                        'Token lifetime exceeds 24 hours. Long-lived stateless JWTs widen the blast radius of credential theft because they cannot be revoked easily.',
                        'Reduce access token TTL to 15-60 minutes and pair with revocable refresh tokens.'
                    );
                }
            }
        }

        if ($nbf !== null && $now + $clockSkewSec < $nbf) {
            $timeAudit['status'] = 'NOT_YET_VALID';
            $addFinding(
                'TOKEN_NOT_YET_VALID',
                'HIGH',
                'Token is not yet valid ("nbf" in the future)',
                'The "nbf" claim is ' . self::formatDuration($nbf - $now) . ' in the future beyond the ' . $clockSkewSec . 's clock skew window.',
                'Synchronize NTP clocks between identity provider and API servers or verify clock skew tolerance.'
            );
        }

        if ($iat !== null && $iat > $now + $clockSkewSec) {
            $addFinding(
                'FUTURE_IAT',
                'LOW',
                'Issued-at ("iat") timestamp is in the future',
                'The "iat" claim is ' . self::formatDuration($iat - $now) . ' ahead of server UTC time.',
                'Check for NTP clock drift on the token-issuing server.'
            );
        }

        $actualIss = isset($payload['iss']) ? (string)$payload['iss'] : '';
        $actualAud = $payload['aud'] ?? null;
        $audList = is_array($actualAud) ? array_map('strval', $actualAud) : ($actualAud !== null ? [(string)$actualAud] : []);

        if ($expectedIss !== '' && $actualIss !== $expectedIss) {
            $addFinding(
                'ISS_MISMATCH',
                'HIGH',
                'Issuer ("iss") does not match expected policy',
                "Expected iss=\"{$expectedIss}\", but token carries iss=\"" . ($actualIss !== '' ? $actualIss : 'missing') . '".',
                'Reject tokens from untrusted issuers and pin the exact OIDC issuer URL.'
            );
        }

        if ($expectedAud !== '' && !in_array($expectedAud, $audList, true)) {
            $addFinding(
                'AUD_MISMATCH',
                'HIGH',
                'Audience ("aud") does not include target API',
                "Expected aud to contain \"{$expectedAud}\", but token carries [" . implode(', ', $audList) . ']. Cross-service token replay risk.',
                'Always validate that "aud" matches your specific API identifier to prevent confused-deputy token replay.'
            );
        } elseif (empty($audList)) {
            $addFinding(
                'MISSING_AUD',
                'LOW',
                'Missing audience ("aud") claim',
                'Token omits "aud", making it harder to scope which backend microservices are allowed to accept it.',
                'Configure your identity provider to emit an explicit "aud" per API resource.'
            );
        }

        $sensitiveKeys = ['password', 'passwd', 'secret', 'api_key', 'apikey', 'credit_card', 'card_number', 'ssn', 'nric', 'ic_number', 'private_key', 'client_secret'];
        $leakedFields = [];
        self::scanSensitiveFields($payload, '', $sensitiveKeys, $leakedFields);
        if (!empty($leakedFields)) {
            $addFinding(
                'PAYLOAD_SENSITIVE_LEAK',
                'HIGH',
                'Sensitive secrets or regulated PII exposed in plaintext JWT payload',
                'JWT payloads are Base64URL-encoded, NOT encrypted. Detected sensitive fields: ' . implode(', ', $leakedFields) . '.',
                'Remove secrets and sensitive PII from JWT claims immediately; store only opaque subject IDs ("sub") and scopes, or use JWE encryption.'
            );
        }

        if ($tokenBytes > 4096) {
            $addFinding(
                'TOKEN_SIZE_BLOAT',
                'MEDIUM',
                "Oversized JWT ({$tokenBytes} bytes exceeds 4 KB browser cookie limit)",
                'Tokens above 4,096 bytes silently drop in browser cookies and frequently trigger HTTP 400 / 431 errors behind Nginx or AWS ALB.',
                'Trim verbose permission arrays or profile blobs from claims; replace with compact role IDs or server-side session lookup.'
            );
        }

        $counts = ['CRITICAL' => 0, 'HIGH' => 0, 'MEDIUM' => 0, 'LOW' => 0];
        foreach ($findings as $f) {
            $counts[$f['severity']] = ($counts[$f['severity']] ?? 0) + 1;
        }
        $penalty = $counts['CRITICAL'] * 40 + $counts['HIGH'] * 22 + $counts['MEDIUM'] * 10 + $counts['LOW'] * 4;
        $score = max(0, 100 - $penalty);

        $verdict = 'PASS';
        if ($counts['CRITICAL'] > 0 || $sigStatus === 'INVALID') {
            $verdict = 'FAIL_CRITICAL';
        } elseif ($counts['HIGH'] > 0) {
            $verdict = 'FAIL_HIGH';
        } elseif ($counts['MEDIUM'] > 0 || $sigStatus === 'UNVERIFIED') {
            $verdict = 'WARN';
        }

        $snippets = self::buildHardenedSnippets($alg, $actualIss ?: $expectedIss, $expectedAud ?: ($audList[0] ?? 'https://api.example.com'), $kid);

        $result = [
            'verdict' => $verdict,
            'score' => $score,
            'signature' => [
                'status' => $sigStatus,
                'algorithm' => $alg !== '' ? $alg : 'missing',
                'kid' => $kid !== '' ? $kid : null,
                'typ' => $typ !== '' ? $typ : null,
                'message' => $sigMessage,
                'matchedKey' => $matchedKeySummary,
            ],
            'metrics' => [
                'tokenBytes' => $tokenBytes,
                'claimCount' => count($payload),
                'jwksKeyCount' => count($jwksKeys),
                'severityCounts' => $counts,
            ],
            'timeAudit' => $timeAudit,
            'header' => $header,
            'payload' => $payload,
            'findings' => $findings,
            'snippets' => $snippets,
        ];
        $result['markdownReport'] = self::buildMarkdownReport($result);

        return $result;
    }

    private static function scanSensitiveFields(array $node, string $prefix, array $sensitiveKeys, array &$leaked): void
    {
        foreach ($node as $k => $v) {
            $path = $prefix === '' ? (string)$k : "{$prefix}.{$k}";
            $lowerKey = strtolower((string)$k);
            foreach ($sensitiveKeys as $needle) {
                if (str_contains($lowerKey, $needle)) {
                    $leaked[] = $path;
                    break;
                }
            }
            if (is_array($v)) {
                self::scanSensitiveFields($v, $path, $sensitiveKeys, $leaked);
            } elseif (is_string($v)) {
                if (preg_match('/^(?:sk_live_|ghp_|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/', $v)) {
                    $leaked[] = "{$path} (credential pattern)";
                }
            }
        }
    }

    private static function formatDuration(int $seconds): string
    {
        $abs = abs($seconds);
        if ($abs < 60) {
            return "{$abs}s";
        }
        if ($abs < 3600) {
            return round($abs / 60, 1) . 'm';
        }
        if ($abs < 86400) {
            return round($abs / 3600, 1) . 'h';
        }
        return round($abs / 86400, 1) . 'd';
    }

    private static function buildHardenedSnippets(string $alg, string $iss, string $aud, string $kid): array
    {
        $safeAlg = in_array($alg, ['RS256', 'RS384', 'RS512', 'ES256', 'ES384'], true) ? $alg : 'RS256';
        $safeIss = $iss !== '' ? $iss : 'https://auth.example.com';
        $safeAud = $aud !== '' ? $aud : 'https://api.example.com';
        $jwksUrl = rtrim($safeIss, '/') . '/.well-known/jwks.json';

        $php = <<<PHP
<?php
// Hardened PHP 8.2 JWT verification checklist (pinned alg + iss + aud + exp)
\$allowedAlgs = ['{$safeAlg}']; // Never trust header.alg or allow "none"
\$expectedIss = '{$safeIss}';
\$expectedAud = '{$safeAud}';
\$jwksUrl     = '{$jwksUrl}';

// 1. Reject missing/unknown kid or non-allowlisted alg before verifying
// 2. Fetch public key by kid from cached JWKS (TTL 5-15m, rate-limited refresh)
// 3. Verify signature with openssl_verify(..., OPENSSL_ALGO_SHA256)
// 4. Enforce: \$payload['iss'] === \$expectedIss && in_array(\$expectedAud, (array)\$payload['aud'], true)
// 5. Enforce: time() <= (\$payload['exp'] + 60) && time() >= ((\$payload['nbf'] ?? 0) - 60)
PHP;

        $node = <<<JS
import { createRemoteJWKSet, jwtVerify } from 'jose';

const JWKS = createRemoteJWKSet(new URL('{$jwksUrl}'));

export async function verifyAccessToken(token) {
  const { payload, protectedHeader } = await jwtVerify(token, JWKS, {
    algorithms: ['{$safeAlg}'],
    issuer: '{$safeIss}',
    audience: '{$safeAud}',
    clockTolerance: '60s',
  });
  return { payload, kid: protectedHeader.kid };
}
JS;

        $nginx = <<<NGINX
# Prevent HTTP 400/431 on large JWT Authorization headers and strip spoofed headers
large_client_header_buffers 4 16k;

location /api/ {
    proxy_set_header Authorization \$http_authorization;
    proxy_pass http://app_upstream;
}
NGINX;

        return [
            'php' => $php,
            'node' => $node,
            'nginx' => $nginx,
        ];
    }

    private static function buildMarkdownReport(array $result): string
    {
        $sig = $result['signature'];
        $m = $result['metrics'];
        $lines = [
            '# JWT & JWKS Security Audit Brief',
            '',
            '- **Verdict**: `' . $result['verdict'] . '` (Score: **' . $result['score'] . '/100**)',
            '- **Signature**: `' . $sig['status'] . '` (`alg=' . $sig['algorithm'] . '`' . ($sig['kid'] ? ', `kid=' . $sig['kid'] . '`' : '') . ')',
            '- **Detail**: ' . $sig['message'],
            '- **Token Footprint**: `' . $m['tokenBytes'] . ' bytes` | `' . $m['claimCount'] . ' claims` | `' . $m['jwksKeyCount'] . ' JWKS keys`',
            '',
            '## Findings (' . count($result['findings']) . ')',
            '',
        ];

        if (empty($result['findings'])) {
            $lines[] = 'No security or RFC 8725 policy violations detected.';
        } else {
            foreach ($result['findings'] as $f) {
                $lines[] = '### [' . $f['severity'] . '] ' . $f['title'] . ' (`' . $f['id'] . '`)';
                $lines[] = '- **Observation**: ' . $f['detail'];
                $lines[] = '- **Remediation**: ' . $f['remediation'];
                $lines[] = '';
            }
        }

        $lines[] = '## Hardened Verification Snippet (`jose` / Node.js)';
        $lines[] = '';
        $lines[] = '```js';
        $lines[] = $result['snippets']['node'];
        $lines[] = '```';

        return implode("\n", $lines) . "\n";
    }
}
