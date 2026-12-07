# Changelog

## v0.8.1 (2026-12-07): renamed to Ciphermap; added LICENSE, SECURITY.md and CI
- **Renamed** from PQC Radar to **Ciphermap** in every user-facing string (docs, web app, report and endpoint-check
  footers, CLI help, User-Agent, CBOM app names, the AWS policy Sid). Python file names are unchanged. The default
  evidence folder is now `ciphermap-output/`. In `pqc-gate.yml`, `PQC_RADAR_REPO`/`PQC_RADAR_REF` are now
  `CIPHERMAP_REPO`/`CIPHERMAP_REF`, pinned to `v0.8.1`.
- **Added** `LICENSE` (MIT), `SECURITY.md` (GitHub private vulnerability reporting, 0.8.x supported, response within
  7 days) and `.github/workflows/tests.yml` (pytest on push and PR; Ubuntu and Windows; Python 3.10-3.12).
- Tests no longer contain key material: the embedded-key test generates its key at runtime.
- `domains.txt` now lists 129 domains.
- 47 tests.

## v0.8.0 (2026-12-07)
- Internal release. No changes to the public tools.

## v0.7.0 (2026-12-07): Public Endpoint Check
- **New `endpoint_check.py`:** the opt-in, one-page Public Endpoint Post-Quantum Check (apex + product hosts, a plain
  next step for each host, and the PCI 12.3.3 scope note).

## v0.6.0 (2026-12-07): real-world field test
- Repo scanner validated on 9 real repositories (Flask, requests, Django, paramiko, pyjwt, pygoat, juice-shop, WebGoat,
  node-forge). After the fixes below: 6 Fix Now findings, all genuine, and no false criticals.
- **Fixed:** code that only builds or strips PEM headers (`"-----BEGIN PRIVATE KEY-----" + ...`) was flagged as a
  committed key. A key now needs a base64 body after the header (works for PEM files and for keys embedded in code strings).
- **Fixed:** DES/3DES/RC4 matches in non-Python files are now "review" warnings. Cipher-name tables such as
  `rc4: 0, des3: 1` are not use.
- **Fixed:** in files implementing ML-KEM hybrids (e.g. paramiko's `mlkem768x25519-sha256`), the X25519 half is reported
  as a PQC pass instead of "quantum-vulnerable".
- Benchmark: TLS 1.2-only servers are counted as "not PQ", not "probe unclear".
- **New `surface_benchmark.py`:** compares the marketing edge (apex) with product hosts (app/api/auth/login/...), with
  wildcard-DNS detection.

## v0.5.1 (2026-12-07): fixes from the first Windows test run
- **False positive fixed:** Flask's `sessions.py` (HMAC-SHA1 via itsdangerous) was reported as "Fix Now". Now:
  - File paths no longer escalate severity ("sessions.py" or "auth/" says nothing about one hash call).
  - Hashes in files that use HMAC (`hmac`, `itsdangerous`) are info: HMAC-MD5/SHA-1 are deprecated, not broken.
  - Critical only for: passwords (MD5 or SHA-1), MD5 in signing/token/auth code, SHA-1 in signing/cert code.
  - Critical findings in `tests/`, `fixtures/`, `examples/`, `docs/`, `test_*.py` become warnings tagged `[test/fixture path]`.
  - Checked on real repos: Flask is now PQ-Ready (1 info). requests is Upgrade Recommended (its test TLS keys are warnings).
    Django's single critical is `MD5PasswordHasher`, a real legacy password hasher.
- Windows paths are normalised to forward slashes in findings and CBOMs.
- The report sorts findings by severity, and skips the edge-config snippets when the domain already negotiates hybrid PQC.

## v0.5.0 (2026-12-06)
- **New `self_test.py`:** runs every check (unit tests, live TLS, repo scanner, CI exit codes, remediation, AWS policy,
  a client dry run on a fake repo with planted problems, the web app and its safety limits, and the benchmark) and bundles
  the results into `self_test_results.zip`.
- **New `TEST_RUN_GUIDE.md`:** a step-by-step guide for Windows/Mac.
- **Fixed:** the regex rules for JavaScript/Java (`createHash('md5')`, `MessageDigest.getInstance("SHA-1")`,
  `generateKeyPairSync('rsa', ...)`, `KeyPairGenerator.getInstance("RSA")`) never matched, because a trailing `\b` after a
  quote character can't match before `)` or `,`. Regression test added.
- Verified live: github.com is detected as X25519MLKEM768 through the new probe.

## v0.4.0 (2026-12-06)

### Correctness
- **TLS probe false negatives fixed.** The ClientHello used random bytes as the ML-KEM-768 public key. FIPS 203 requires servers to
  run a modulus check (all coefficients < 3329), so OpenSSL ≥ 3.5 servers (e.g. NGINX with PQC enabled) aborted the handshake and
  the scanner reported "no PQC". The probe now sends a well-formed encapsulation key. A test covers this against a real OpenSSL 3.5 server.
- **Fragmented ServerHello handled.** A hybrid ServerHello is about 1.1 KB and often arrives in several TCP segments. A single `recv()` could
  truncate it, so a full-record reader now reassembles it.
- **"Unknown" is no longer reported as "no PQC".** If the probe gets no parseable ServerHello, the result is `PQC: UNKNOWN`.
- **MD5/SHA-1 classified by context.** Critical only in security-relevant code (passwords, signatures, tokens, HMAC, auth).
  Info for `usedforsecurity=False` and for checksums/cache keys. Warning ("review") otherwise. Regex matches in non-Python
  files are warnings.
- Regex rules skip comment-only lines. Prose strings mentioning "ML-DSA" no longer count as PQC adoption.
- CloudFront policy name corrected to `TLSv1.3_2025`, and the snippet comment now matches the generated setting.
- NGINX notes: needs NGINX ≥ 1.25.1 for `http2 on;`, and OpenSSL 3.5 (Ubuntu 24.04's 3.0 is not enough). Removed the unverified OQS claim.
- Benchmark "Immediate Risk" counter fixed (it compared against a string that was never produced).

### Security (web app)
- **DNS-rebinding SSRF closed.** The validated IP is pinned and every socket connects to it; SNI still uses the hostname.
- `is_global` check: blocks CGNAT 100.64/10, `0.0.0.0`, IPv4-mapped/6to4 IPv6, documentation and benchmark ranges.
- Only ports 443/8443 can be scanned from the web, so the app can't be used as a port scanner.
- Proxy-aware client IP (`CLIENT_IP_HEADER`), plus global and per-target rate limits and memory pruning.
- Docker image runs as a non-root user and copies only the needed files.

### Presentation
- Letter grades (A–F) replaced by neutral tiers: PQ-Ready, Upgrade Recommended, Action Required, Fix Now, Unknown.
  Classical TLS 1.3 is "Upgrade Recommended", not a fail.
- Report reworded from "Audit Evidence Pack" to an assessment with "supporting documentation", with an explicit
  not-an-attestation disclaimer, a "not covered" list and a "Sample report" banner in demo mode.
- Advice made actionable: no ML-DSA web-certificate migration (not possible yet); ML-DSA pilots in AWS KMS for internal signing;
  the 90-day goal is to prove key-rotation agility once.

### New
- `collect_evidence.py` for customer-run mode, and `generate_audit_report.py --bundle`.
- The CI gate now works in any repository (fetches the scanner at a pinned tag).
- Test suite (36 tests).
- Docs consolidated into `TECHNICAL_GUIDE.md`.
