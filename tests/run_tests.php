<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/CryptoDer.php';
require_once __DIR__ . '/../src/AuditEngine.php';
require_once __DIR__ . '/../src/Presets.php';

use JwtJwksAuditor\AuditEngine;
use JwtJwksAuditor\CryptoDer;
use JwtJwksAuditor\Presets;

$passed = 0;
$failed = 0;

function assertTrue(bool $cond, string $message): void
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "[PASS] {$message}\n";
    } else {
        $failed++;
        echo "[FAIL] {$message}\n";
    }
}

$presets = Presets::all();
$healthy = $presets[0];
$res1 = AuditEngine::audit($healthy);
assertTrue($res1['signature']['status'] === 'VALID', 'RS256 JWKS signature verifies via pure-PHP DER conversion');
assertTrue($res1['verdict'] === 'PASS' && $res1['score'] === 100, 'Healthy RS256 token scores 100/100 PASS');

$incident = $presets[1];
$res2 = AuditEngine::audit($incident);
$ids2 = array_column($res2['findings'], 'id');
assertTrue($res2['verdict'] === 'FAIL_CRITICAL', 'Incident preset returns FAIL_CRITICAL');
assertTrue(in_array('ALG_NONE_BYPASS', $ids2, true), 'Detects alg:none bypass');
assertTrue(in_array('HEADER_INJECTION_JKU', $ids2, true), 'Detects dangerous jku header injection');
assertTrue(in_array('TOKEN_EXPIRED', $ids2, true), 'Detects expired token');
assertTrue(in_array('PAYLOAD_SENSITIVE_LEAK', $ids2, true), 'Detects plaintext secret/PII leak in payload');

$ecRes = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
$ecDet = openssl_pkey_get_details($ecRes);
$ecJwk = [
    'kty' => 'EC',
    'use' => 'sig',
    'alg' => 'ES256',
    'kid' => 'ec-test-1',
    'crv' => 'P-256',
    'x' => CryptoDer::base64UrlEncode($ecDet['ec']['x']),
    'y' => CryptoDer::base64UrlEncode($ecDet['ec']['y']),
];
$now = time();
$esToken = Presets::signEc256(
    ['alg' => 'ES256', 'typ' => 'JWT', 'kid' => 'ec-test-1'],
    ['iss' => 'https://idp.test', 'aud' => 'https://api.test', 'sub' => 'u1', 'iat' => $now - 10, 'exp' => $now + 600],
    $ecRes
);
$res3 = AuditEngine::audit([
    'token' => $esToken,
    'jwks' => json_encode(['keys' => [$ecJwk]]),
    'expectedIss' => 'https://idp.test',
    'expectedAud' => 'https://api.test',
]);
assertTrue($res3['signature']['status'] === 'VALID' && $res3['verdict'] === 'PASS', 'ES256 JWK + raw R||S DER signature verifies PASS');

$rot = $presets[2];
$res4 = AuditEngine::audit($rot);
$ids4 = array_column($res4['findings'], 'id');
assertTrue(in_array('KID_NOT_FOUND', $ids4, true), 'Detects stale kid missing from JWKS');
assertTrue(in_array('TOKEN_SIZE_BLOAT', $ids4, true), 'Detects >4KB oversized JWT cookie bloat');
assertTrue(in_array('EXCESSIVE_TTL', $ids4, true), 'Detects >24h excessive access token TTL');

$harSample = json_encode([
    'log' => [
        'version' => '1.2',
        'entries' => [
            [
                'request' => [
                    'headers' => [
                        ['name' => 'Authorization', 'value' => 'Bearer ' . $healthy['token']],
                    ],
                ],
            ],
        ],
    ],
]);
$ext = AuditEngine::extractArtifacts($harSample, 'capture.har');
assertTrue($ext['detectedFormat'] === 'har' && count($ext['tokens']) === 1, 'Extracts Bearer JWT from real .har capture');

$hsHeader = CryptoDer::base64UrlEncode(json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
$hsPayload = CryptoDer::base64UrlEncode(json_encode(['sub' => 'u2', 'exp' => $now + 300, 'aud' => 'api']));
$weakSecret = 'short-secret';
$hsSig = CryptoDer::base64UrlEncode(hash_hmac('sha256', "{$hsHeader}.{$hsPayload}", $weakSecret, true));
$res5 = AuditEngine::audit([
    'token' => "{$hsHeader}.{$hsPayload}.{$hsSig}",
    'hmacSecret' => $weakSecret,
    'jwks' => $healthy['jwks'],
]);
$ids5 = array_column($res5['findings'], 'id');
assertTrue(in_array('ALG_CONFUSION_RISK', $ids5, true), 'Detects HS256 + asymmetric JWKS algorithm confusion risk');
assertTrue(in_array('WEAK_HMAC_SECRET', $ids5, true), 'Detects weak <256-bit HMAC secret');
assertTrue(str_contains($res5['markdownReport'], '# JWT & JWKS Security Audit Brief'), 'Generates complete Markdown audit report');

echo "\nSummary: {$passed} passed, {$failed} failed.\n";
exit($failed === 0 ? 0 : 1);
