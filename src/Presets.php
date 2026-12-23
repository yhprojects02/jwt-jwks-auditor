<?php
declare(strict_types=1);

namespace JwtJwksAuditor;

final class Presets
{
    private static ?array $cached = null;

    public static function all(): array
    {
        if (self::$cached !== null) {
            return self::$cached;
        }

        $now = time();

        $rsaRes = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $rsaDetails = openssl_pkey_get_details($rsaRes);
        $rsaKid = 'auth-prod-2026-q4';
        $rsaJwk = [
            'kty' => 'RSA',
            'use' => 'sig',
            'alg' => 'RS256',
            'kid' => $rsaKid,
            'n' => CryptoDer::base64UrlEncode($rsaDetails['rsa']['n']),
            'e' => CryptoDer::base64UrlEncode($rsaDetails['rsa']['e']),
        ];
        $rsToken = self::signRsa(
            ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $rsaKid],
            [
                'iss' => 'https://auth.easyflowtech.com',
                'sub' => 'usr_01JFQ8M4W9C2',
                'aud' => ['https://api.easyflowtech.com/v2'],
                'iat' => $now - 120,
                'nbf' => $now - 120,
                'exp' => $now + 900,
                'scope' => 'orders:read invoices:write',
                'tenant_id' => 'my-johor-04',
            ],
            $rsaRes
        );

        $noneHeader = CryptoDer::base64UrlEncode(json_encode([
            'alg' => 'none',
            'typ' => 'JWT',
            'jku' => 'https://attacker.invalid/spoof-jwks.json',
        ], JSON_UNESCAPED_SLASHES));
        $nonePayload = CryptoDer::base64UrlEncode(json_encode([
            'iss' => 'https://staging-auth.internal',
            'sub' => 'admin_root',
            'aud' => 'https://billing.internal',
            'iat' => $now - 900000,
            'exp' => $now - 3600,
            'role' => 'superadmin',
            'api_key' => 'demo_api_secret_placeholder_9988',
            'nric' => '940218-01-5521',
        ], JSON_UNESCAPED_SLASHES));
        $incidentToken = $noneHeader . '.' . $nonePayload . '.';

        $ecRes = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $ecDetails = openssl_pkey_get_details($ecRes);
        $ecJwk = [
            'kty' => 'EC',
            'use' => 'sig',
            'alg' => 'ES256',
            'kid' => 'ec-edge-2026-new',
            'crv' => 'P-256',
            'x' => CryptoDer::base64UrlEncode($ecDetails['ec']['x']),
            'y' => CryptoDer::base64UrlEncode($ecDetails['ec']['y']),
        ];
        $bloatedPerms = [];
        for ($i = 1; $i <= 145; $i++) {
            $bloatedPerms[] = sprintf('tenant:sg-01:module:ledger:resource_%03d:read_write_export', $i);
        }
        $esToken = self::signEc256(
            ['alg' => 'ES256', 'typ' => 'JWT', 'kid' => 'ec-edge-2026-retired'],
            [
                'iss' => 'https://auth.easyflowtech.com',
                'sub' => 'svc_settlement_worker',
                'aud' => 'https://api.easyflowtech.com/v2',
                'iat' => $now - 60,
                'exp' => $now + 604800,
                'permissions' => $bloatedPerms,
            ],
            $ecRes
        );

        self::$cached = [
            [
                'id' => 'rs256-healthy',
                'name' => 'Healthy RS256 + JWKS',
                'summary' => 'Valid 2048-bit RS256 token matched by kid against a live JWKS keyset with 15m TTL.',
                'token' => $rsToken,
                'jwks' => json_encode(['keys' => [$rsaJwk]], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
                'pem' => '',
                'hmacSecret' => '',
                'expectedIss' => 'https://auth.easyflowtech.com',
                'expectedAud' => 'https://api.easyflowtech.com/v2',
                'clockSkewSec' => 60,
            ],
            [
                'id' => 'incident-critical',
                'name' => 'Critical Forgery & PII Leak',
                'summary' => 'Unsigned alg:none bypass, jku header injection, expired timestamp, wrong audience, and plaintext secret leak.',
                'token' => $incidentToken,
                'jwks' => json_encode(['keys' => [$rsaJwk]], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
                'pem' => '',
                'hmacSecret' => '',
                'expectedIss' => 'https://auth.easyflowtech.com',
                'expectedAud' => 'https://api.easyflowtech.com/v2',
                'clockSkewSec' => 60,
            ],
            [
                'id' => 'es256-rotation-bloat',
                'name' => 'ES256 Key Rotation & >4KB Bloat',
                'summary' => 'Stale kid mismatch after JWKS rotation, 7-day excessive TTL, and oversized 4KB+ cookie header.',
                'token' => $esToken,
                'jwks' => json_encode(['keys' => [$ecJwk]], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
                'pem' => '',
                'hmacSecret' => '',
                'expectedIss' => 'https://auth.easyflowtech.com',
                'expectedAud' => 'https://api.easyflowtech.com/v2',
                'clockSkewSec' => 60,
            ],
        ];

        return self::$cached;
    }

    public static function signRsa(array $header, array $payload, $privateKey): string
    {
        $h = CryptoDer::base64UrlEncode(json_encode($header, JSON_UNESCAPED_SLASHES));
        $p = CryptoDer::base64UrlEncode(json_encode($payload, JSON_UNESCAPED_SLASHES));
        $sig = '';
        openssl_sign("{$h}.{$p}", $sig, $privateKey, OPENSSL_ALGO_SHA256);
        return "{$h}.{$p}." . CryptoDer::base64UrlEncode($sig);
    }

    public static function signEc256(array $header, array $payload, $privateKey): string
    {
        $h = CryptoDer::base64UrlEncode(json_encode($header, JSON_UNESCAPED_SLASHES));
        $p = CryptoDer::base64UrlEncode(json_encode($payload, JSON_UNESCAPED_SLASHES));
        $derSig = '';
        openssl_sign("{$h}.{$p}", $derSig, $privateKey, OPENSSL_ALGO_SHA256);
        $rawSig = CryptoDer::derEcdsaToJws($derSig, 32);
        return "{$h}.{$p}." . CryptoDer::base64UrlEncode($rawSig);
    }
}
