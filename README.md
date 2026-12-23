# JWT JWKS Auditor

Zero-dependency **PHP 8.2+** cryptographic JWT/JWKS/PEM signature verifier and RFC 8725 auth security auditor with a light-first architectural workbench.

Drop real browser `.har` captures, `.http` requests, `jwks.json` keysets, `.pem` public keys, or raw Bearer tokens to verify **RS256/384/512**, **ES256/384**, and **HS256/384/512** signatures via native OpenSSL, audit 12+ real-world security flaws in memory, and export hardened verification snippets and Markdown audit briefs.

## Features

- **User-First Multi-File Upload**: Drag and drop `.har`, `.http`, `jwks.json`, `.pem`/`.pub`, or `.txt`/`.log` files. Automatically extracts all `Authorization: Bearer` tokens, JWKS keysets, and PEM keys strictly in RAM (zero database or disk persistence).
- **Pure-PHP 8.2 ASN.1 DER Cryptography**: Converts RSA (`n`, `e`) and EC (`P-256` / `P-384` `x`, `y`) JWKs into SubjectPublicKeyInfo (SPKI) PEMs and translates JWS ECDSA `R || S` signatures into ASN.1 DER for native `openssl_verify` with zero Composer dependencies.
- **12+ RFC 8725 Security Audits**: Detects `alg: none` bypasses, HS/RS algorithm confusion, `jku`/`x5u`/`jwk` header injection, stale `kid` rotation mismatches, weak RSA (< 2048-bit) and HMAC (< 256-bit) keys, expired/`nbf` clock skew, excessive access-token TTL (> 24h), `iss`/`aud` mismatches, plaintext secret/PII leakage in payloads, and `> 4 KB` cookie/header bloat.
- **One-Click Exports & Hardened Snippets**: Copy or download **Markdown Audit Briefs (`.md`)** and **JSON Telemetry (`.json`)**, plus ready-to-paste `jose` (Node.js), PHP 8.2, and Nginx hardening snippets tailored to the inspected token.

## Local Quickstart

Requirements: **PHP 8.2+** with the built-in `openssl` extension (no Composer or database required).

```bash
cp .env.example .env
make test
make run
```

Open `http://localhost:8080` in your browser.

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8080` | HTTP port bound by the PHP 8.2 server |

## API Endpoints

- `GET /api/health` — Returns engine status, `storageMode: "stateless-memory"`, and PHP/OpenSSL capability check.
- `GET /api/presets` — Returns 3 runtime-signed OpenSSL scenarios (Healthy RS256 + JWKS, Critical Forgery & PII Leak, ES256 Rotation & >4KB Bloat).
- `POST /api/extract` — Accepts `multipart/form-data` uploads (`.har`, `.http`, `.json`, `.pem`, `.txt`) and extracts tokens, JWKS, and PEM keys in memory.
- `POST /api/audit` — Accepts JSON or `multipart/form-data`, performs cryptographic verification and RFC 8725 checks, and returns structured findings, hardened snippets, and a Markdown report.

## Docker & Dokploy Deployment

### Pull Pre-built GHCR Image

```bash
docker run --rm -p 8080:8080 -e PORT=8080 ghcr.io/yhprojects02/jwt-jwks-auditor:latest
```

### Build Locally

```bash
docker build -t jwt-jwks-auditor .
docker run --rm -p 8080:8080 -e PORT=8080 jwt-jwks-auditor
```

### Dokploy Setup

1. Create a Docker application pointing to `ghcr.io/yhprojects02/jwt-jwks-auditor:latest`.
2. Set environment variable `PORT=8080`.
3. Attach your domain (container port `8080`) and deploy.
