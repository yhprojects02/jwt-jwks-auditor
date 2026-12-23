<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/CryptoDer.php';
require_once __DIR__ . '/../src/AuditEngine.php';
require_once __DIR__ . '/../src/Presets.php';

use JwtJwksAuditor\AuditEngine;
use JwtJwksAuditor\Presets;

$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if ($uri !== '/' && !str_starts_with($uri, '/api/')) {
    $staticPath = realpath(__DIR__ . $uri);
    if ($staticPath !== false && str_starts_with($staticPath, realpath(__DIR__)) && is_file($staticPath)) {
        $ext = strtolower(pathinfo($staticPath, PATHINFO_EXTENSION));
        $mime = match ($ext) {
            'html' => 'text/html; charset=utf-8',
            'css' => 'text/css; charset=utf-8',
            'js' => 'application/javascript; charset=utf-8',
            'svg' => 'image/svg+xml',
            'png' => 'image/png',
            'json' => 'application/json; charset=utf-8',
            default => 'application/octet-stream',
        };
        header("Content-Type: {$mime}");
        readfile($staticPath);
        exit;
    }
}

if ($uri === '/' || $uri === '/index.html') {
    header('Content-Type: text/html; charset=utf-8');
    readfile(__DIR__ . '/index.html');
    exit;
}

header('Content-Type: application/json; charset=utf-8');

if ($uri === '/api/health' && $method === 'GET') {
    echo json_encode([
        'status' => 'ok',
        'storageMode' => 'stateless-memory',
        'schema' => 'none',
        'engine' => 'php82-jwt-jwks-auditor',
        'phpVersion' => PHP_VERSION,
        'openssl' => extension_loaded('openssl'),
    ], JSON_UNESCAPED_SLASHES);
    exit;
}

if ($uri === '/api/presets' && $method === 'GET') {
    echo json_encode(['presets' => Presets::all()], JSON_UNESCAPED_SLASHES);
    exit;
}

if ($uri === '/api/extract' && $method === 'POST') {
    try {
        $extracted = [];
        $allTokens = [];
        $jwksJson = '';
        $pemKey = '';

        if (!empty($_FILES)) {
            foreach ($_FILES as $fileEntry) {
                $names = is_array($fileEntry['name']) ? $fileEntry['name'] : [$fileEntry['name']];
                $tmps = is_array($fileEntry['tmp_name']) ? $fileEntry['tmp_name'] : [$fileEntry['tmp_name']];
                $errors = is_array($fileEntry['error']) ? $fileEntry['error'] : [$fileEntry['error']];
                for ($i = 0; $i < count($names); $i++) {
                    if (($errors[$i] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
                        continue;
                    }
                    $raw = file_get_contents($tmps[$i]);
                    if ($raw === false) {
                        continue;
                    }
                    $info = AuditEngine::extractArtifacts($raw, (string)$names[$i]);
                    $extracted[] = [
                        'filename' => $info['filename'],
                        'detectedFormat' => $info['detectedFormat'],
                        'tokenCount' => count($info['tokens']),
                        'hasJwks' => $info['jwksJson'] !== '',
                        'hasPem' => $info['pemKey'] !== '',
                    ];
                    foreach ($info['tokens'] as $t) {
                        if (!in_array($t, $allTokens, true)) {
                            $allTokens[] = $t;
                        }
                    }
                    if ($info['jwksJson'] !== '') {
                        $jwksJson = $info['jwksJson'];
                    }
                    if ($info['pemKey'] !== '') {
                        $pemKey = $info['pemKey'];
                    }
                }
            }
        } else {
            $body = file_get_contents('php://input') ?: '';
            $json = json_decode($body, true);
            $content = is_array($json) ? (string)($json['content'] ?? '') : $body;
            $filename = is_array($json) ? (string)($json['filename'] ?? 'pasted-input.txt') : 'pasted-input.txt';
            $info = AuditEngine::extractArtifacts($content, $filename);
            $extracted[] = [
                'filename' => $info['filename'],
                'detectedFormat' => $info['detectedFormat'],
                'tokenCount' => count($info['tokens']),
                'hasJwks' => $info['jwksJson'] !== '',
                'hasPem' => $info['pemKey'] !== '',
            ];
            $allTokens = $info['tokens'];
            $jwksJson = $info['jwksJson'];
            $pemKey = $info['pemKey'];
        }

        echo json_encode([
            'files' => $extracted,
            'tokens' => $allTokens,
            'jwks' => $jwksJson,
            'pem' => $pemKey,
        ], JSON_UNESCAPED_SLASHES);
    } catch (\Throwable $e) {
        http_response_code(400);
        echo json_encode(['error' => $e->getMessage()], JSON_UNESCAPED_SLASHES);
    }
    exit;
}

if ($uri === '/api/audit' && $method === 'POST') {
    try {
        $contentType = $_SERVER['CONTENT_TYPE'] ?? '';
        $payload = [];

        if (str_contains($contentType, 'multipart/form-data')) {
            $payload = [
                'token' => (string)($_POST['token'] ?? ''),
                'jwks' => (string)($_POST['jwks'] ?? ''),
                'pem' => (string)($_POST['pem'] ?? ''),
                'hmacSecret' => (string)($_POST['hmacSecret'] ?? ''),
                'expectedIss' => (string)($_POST['expectedIss'] ?? ''),
                'expectedAud' => (string)($_POST['expectedAud'] ?? ''),
                'clockSkewSec' => (int)($_POST['clockSkewSec'] ?? 60),
            ];
            foreach ($_FILES as $fileEntry) {
                if (($fileEntry['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
                    $raw = file_get_contents($fileEntry['tmp_name']);
                    if ($raw !== false) {
                        $info = AuditEngine::extractArtifacts($raw, (string)$fileEntry['name']);
                        if ($payload['token'] === '' && !empty($info['tokens'])) {
                            $payload['token'] = $info['tokens'][0];
                        }
                        if ($payload['jwks'] === '' && $info['jwksJson'] !== '') {
                            $payload['jwks'] = $info['jwksJson'];
                        }
                        if ($payload['pem'] === '' && $info['pemKey'] !== '') {
                            $payload['pem'] = $info['pemKey'];
                        }
                    }
                }
            }
        } else {
            $rawBody = file_get_contents('php://input') ?: '';
            $decoded = json_decode($rawBody, true);
            if (!is_array($decoded)) {
                throw new \InvalidArgumentException('Invalid JSON request body.');
            }
            $payload = $decoded;
        }

        $result = AuditEngine::audit($payload);
        echo json_encode($result, JSON_UNESCAPED_SLASHES);
    } catch (\InvalidArgumentException $e) {
        http_response_code(400);
        echo json_encode(['error' => $e->getMessage()], JSON_UNESCAPED_SLASHES);
    } catch (\Throwable $e) {
        http_response_code(500);
        echo json_encode(['error' => 'Audit failed: ' . $e->getMessage()], JSON_UNESCAPED_SLASHES);
    }
    exit;
}

http_response_code(404);
echo json_encode(['error' => 'Not found'], JSON_UNESCAPED_SLASHES);
