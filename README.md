# Ciphermap

Open-source, read-only post-quantum readiness toolkit for small and mid-sized engineering teams:
**Scan → Fix → Prevent**, with OWASP CycloneDX v1.6 CBOM output.

| File | What it does |
|---|---|
| `pqc_scan.py` | Probes a public TLS endpoint with its own TLS 1.3 ClientHello offering `X25519MLKEM768` (works with any local OpenSSL) plus certificate checks |
| `repo_cbom_scan.py` | Python AST + multi-language pattern scan, PEM/key detection, dependency inventory, context-aware MD5/SHA-1 classification, `--fail-on` for CI |
| `aws_pqc_scan.py` | Read-only AWS KMS & ACM inventory (4 metadata permissions) |
| `collect_evidence.py` | **Customer-run mode**: runs all scanners locally and bundles JSON results (no code, keys or credentials) |
| `pqc_remediate.py` | Config snippets for NGINX (OpenSSL ≥ 3.5), AWS ALB, CloudFront, Cloudflare |
| `generate_audit_report.py` | Print-to-PDF crypto-agility assessment report (`--bundle`, `--demo`) |
| `benchmark_tls.py` + `domains.txt` | Polite, concurrent passive benchmark (aggregate stats only) |
| `app.py` | FastAPI web UI + API with SSRF pinning, port allow-list, per-IP/global/per-target rate limits, Zip-Slip protection |
| `pqc_tiers.py` | Shared risk tiers: PQ-Ready · Upgrade Recommended · Action Required · Fix Now · Unknown (no letter grades) |
| `.github/workflows/pqc-gate.yml` | Drop-in GitHub Actions gate (fetches the scanner at a pinned tag) |
| `surface_benchmark.py` | Marketing edge vs product edge (app/api/auth...) PQC adoption, aggregate stats only |
| `endpoint_check.py` | Opt-in one-page public endpoint check, run only for an organisation that asked for it |
| `self_test.py` | Runs every check end to end and bundles `self_test_results.zip` |
| `tests/` | 47 unit + local integration tests (`python -m pytest -q`) |

## Quickstart
```bash
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt pytest httpx
python -m pytest -q
python pqc_scan.py cloudflare.com
uvicorn app:app --reload        # http://127.0.0.1:8000
```

Docs:
- **TEST_RUN_GUIDE.md**: start here. A full test run on your PC (`python self_test.py`)
- **TECHNICAL_GUIDE.md**: step-by-step laptop setup, every tool, benchmark, deployment, troubleshooting
- **CHANGELOG.md**: what changed in each version and why
- **SECURITY.md**: how to report a vulnerability

## Scope and limits
Covers public TLS, source code (deepest for Python) and AWS KMS/ACM. It does **not** cover internal mTLS, SSH, HSMs,
databases or vendor integrations. Reports are technical assessments, not audit opinions or attestations.

License: MIT (see [LICENSE](LICENSE)). Security issues: see [SECURITY.md](SECURITY.md).
