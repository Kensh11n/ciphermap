# Ciphermap: Technical Guide (Run Everything on Your Laptop)

> **First time?** Follow `TEST_RUN_GUIDE.md` instead. It runs everything below with a single `python self_test.py`. Use this guide as the reference for each tool.

This guide takes you from the ZIP file to a tested tool, a benchmark, a client report and a live web app. Each step says what you should see. If you don't see it, stop and check that step before going on.

Commands are given for **Windows (PowerShell)** and **macOS/Linux**. On Windows, type `python` where the macOS/Linux commands say `python3`.

---

## 0. What you need

| Requirement | Check with | Notes |
|---|---|---|
| Python 3.10 or newer | `python --version` (Windows) / `python3 --version` | 3.11 or 3.12 recommended. On Windows, tick "Add Python to PATH" during install. |
| Internet access | | Live TLS scans connect to real servers on port 443. |
| Git (optional) | `git --version` | Only needed to publish the repo. |
| AWS account (optional) | | Only for the KMS/ACM scanner. Everything else works without one. |

Your local OpenSSL version does **not** matter. The post-quantum probe builds its own TLS 1.3 ClientHello in Python.

---

## 1. Unzip and set up a virtual environment

**Windows (PowerShell):**
```powershell
git clone https://github.com/Kensh11n/ciphermap.git
cd ciphermap
python -m venv .venv
.venv\Scripts\Activate.ps1
# If PowerShell refuses to run the script:
#   Set-ExecutionPolicy -Scope CurrentUser RemoteSigned   (then try again)
pip install -r requirements.txt pytest httpx
```

**macOS / Linux:**
```bash
git clone https://github.com/Kensh11n/ciphermap.git
cd ciphermap
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest httpx
```

**Expect:** your prompt starts with `(.venv)` and pip finishes without errors.

---

## 2. Run the test suite (2 seconds)

```bash
python -m pytest -q
```

**Expect:** `47 passed`. Among other things, the tests cover:
- MD5/SHA-1 context classification: `critical` in password/signature code, `info` for cache keys, `warning` when the context is unclear
- comments and strings never trigger findings
- SSRF protection: blocks private, loopback, CGNAT (100.64/10), `0.0.0.0` and IPv4-mapped IPv6 addresses, and pins the validated IP
- the TLS reader reassembles fragmented ServerHello records
- a real local TLS 1.3 handshake, end to end
- the generated ML-KEM key passes the FIPS 203 modulus check (see section 9)
- the report contains no letter grades and is labelled as a sample in demo mode

If `test_local_server_end_to_end` fails only on your machine, your firewall is probably blocking localhost sockets. The rest of the suite is still valid.

---

## 3. Scan a live domain (`pqc_scan.py`)

```bash
python pqc_scan.py cloudflare.com
python pqc_scan.py google.com
python pqc_scan.py example.com
```

**Expect** roughly the following (results depend on each site's current setup):

| Domain | Likely tier | Key exchange |
|---|---|---|
| cloudflare.com | PQ-Ready | X25519MLKEM768 |
| google.com | PQ-Ready | X25519MLKEM768 |
| A site that hasn't enabled PQ yet | Upgrade Recommended | x25519 |

Save the output as JSON for the report:
```bash
python pqc_scan.py cloudflare.com --json > tls.json
python pqc_scan.py cloudflare.com --cbom > tls-cbom.json
```

The five tiers are **PQ-Ready, Upgrade Recommended, Action Required, Fix Now** and **Unknown**. There are no A–F letter grades. Classical TLS 1.3 is rated "Upgrade Recommended", not a failure, because it is still the norm on most of the internet.

If you get **Key Exchange: ... (PQC: UNKNOWN)**, the server didn't answer the probe cleanly (it may be TLS 1.2-only, behind a middlebox, or slow). Re-run with `--timeout 10`. Never quote an UNKNOWN result as "no PQC".

---

## 4. Scan a repository (`repo_cbom_scan.py`)

```bash
python repo_cbom_scan.py .                       # scan this project itself
python repo_cbom_scan.py path/to/any/repo --json > repo.json
python repo_cbom_scan.py path/to/any/repo --cbom-out repo-cbom.json
```

**Expect on this project:** `Upgrade Recommended`, with one warning about RSA key generation in `tests/conftest.py`. That warning is correct, because the test suite does generate a certificate key.

**CI exit-code check (macOS/Linux):**
```bash
mkdir -p /tmp/bad /tmp/ok
printf 'import hashlib\ndef check_password(p):\n    return hashlib.md5(p)\n' > /tmp/bad/a.py
printf 'import hashlib\ndef etag(b):\n    return hashlib.md5(b)\n' > /tmp/ok/a.py
python3 repo_cbom_scan.py /tmp/bad --fail-on critical; echo "exit=$?"   # expect exit=2
python3 repo_cbom_scan.py /tmp/ok  --fail-on critical; echo "exit=$?"   # expect exit=0
```
**Windows:** create the same two files in Notepad, run the same commands, then `echo $LASTEXITCODE`.

**How weak hashes are classified:**

| Situation | Severity |
|---|---|
| `hashlib.md5(x, usedforsecurity=False)` | info |
| In a function, class, variable or path whose name mentions password, token, sign, hmac, auth, verify, secret, session, otp… | **critical** |
| Name mentions etag, cache, checksum, dedup, idempotency, fingerprint… | info |
| Anything else | warning ("review") |
| Non-Python files (regex) | warning (needs a human review) |

Only `critical` findings block merges under `--fail-on critical`.

---

## 5. Generate remediation configs (`pqc_remediate.py`)

```bash
python pqc_remediate.py api.example.com --platform all
python pqc_remediate.py api.example.com --platform aws_alb
python pqc_remediate.py api.example.com --platform aws_cloudfront --strict-tls13
```

Things worth knowing before you show these snippets to anyone:
- **AWS ALB:** `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` is the console default. Listeners created with the CLI, CloudFormation or Terraform still default to a 2016 policy, and that is where you will find gaps.
- **CloudFront:** hybrid PQ is automatic on every policy. The setting only controls the minimum TLS version (`TLSv1.2_2021` or `TLSv1.3_2025`).
- **Cloudflare:** hybrid PQ is automatic on TLS 1.3.
- **NGINX:** needs OpenSSL 3.5 or newer. Ubuntu 24.04's stock OpenSSL 3.0 is not enough, which makes self-hosted NGINX the most common real gap.

---

## 6. AWS inventory (optional, `aws_pqc_scan.py`)

Without an AWS account:
```bash
python aws_pqc_scan.py --print-iam-policy
```
**Expect:** a policy with exactly four actions: `kms:ListKeys`, `kms:DescribeKey`, `acm:ListCertificates` and `acm:DescribeCertificate`.

With an account (use a profile limited to that policy):
```bash
python aws_pqc_scan.py --region ap-south-1 --profile readonly --json > aws.json
```

---

## 7. Customer-run mode (`collect_evidence.py`)

This is how you work with clients. **They run the scan; you never receive IAM access, credentials or source code.**

Send the client the repo link and this one command:
```bash
python collect_evidence.py --domain api.theircompany.com --repo ./their-service [--aws-region us-east-1 --aws-profile readonly]
```
They send back `ciphermap-output.zip`, which contains only JSON files: algorithm names, key sizes, certificate metadata, file paths with line numbers, and ARNs.

To try it yourself:
```bash
python collect_evidence.py --domain cloudflare.com --repo .
```

---

## 8. Build the client report (`generate_audit_report.py`)

```bash
# Sample report (clearly labelled "Sample report", fictional company)
python generate_audit_report.py --demo --out sample_audit_report.html

# Real report from a client's bundle (unzip it first)
python generate_audit_report.py --client "Their Company" --auditor "Your Name" \
    --bundle ciphermap-output --platform aws_alb --out their_report.html
```
Open the HTML file in Chrome, click **Print / Save as PDF**, set margins to **Default** and turn **Background graphics** on.

Use `--platform` to include only the snippet that matches the client's stack. Four platforms' worth of config in one report looks like a template.

---

## 9. Run the 129-domain benchmark (`benchmark_tls.py`)

```bash
python benchmark_tls.py --domains domains.txt --out benchmark.csv --summary-json summary.json
```
It takes about 1–3 minutes. **Expect** a summary like:
```
Targets Attempted: 129
Successful Scans:  1xx (Failed: x)
Hybrid PQC Ready:  xx (xx%)
TLS 1.3 Enabled:   xxx (xx%)
Fix Now tier:      x
PQC probe unclear: x   (re-run these before quoting numbers)
Tier Breakdown:    {...}
```
**Before you publish any number:**
1. Re-run the domains in the "PQC probe unclear" and "Failed" groups with `--timeout 10`.
2. For three of the "Upgrade Recommended" domains, confirm by hand: open the site in Chrome → DevTools → Security tab. The key exchange shows `X25519MLKEM768` when PQ is negotiated.
3. Publish **aggregate numbers only**.

**Why the probe had to be fixed (a good talking point):** the first version sent random bytes as the ML-KEM public key. FIPS 203 requires servers to check that every 12-bit coefficient is below 3329. Random bytes fail that check, so OpenSSL 3.5 servers rejected the handshake, and the scanner reported "no PQC" for exactly the NGINX setups it was meant to verify. The probe now sends a well-formed key, and the test suite checks this against a real OpenSSL 3.5 server.

---

## 10. Run the web app locally (`app.py`)

```bash
uvicorn app:app --reload
```
Open http://127.0.0.1:8000 and try all four tabs. The API docs are at `/docs`.

Safety limits that are active by default:
- only ports 443 and 8443 can be scanned
- requests per minute: 20 per IP, 120 overall, and 3 for the same target
- private, reserved and CGNAT addresses are refused, and the scanner connects to the IP that was validated

To scan a server on your own machine, set `ALLOW_LOCAL_SCAN=1` (never on a public deployment):
```bash
# macOS/Linux
ALLOW_LOCAL_SCAN=1 uvicorn app:app --reload
# Windows PowerShell
$env:ALLOW_LOCAL_SCAN="1"; uvicorn app:app --reload
```

---

## 11. Deploy the free web grader

1. **Get the code:** `git clone https://github.com/Kensh11n/ciphermap.git` (or your fork).
2. **CI gate:** `.github/workflows/pqc-gate.yml` downloads the scanner from `Kensh11n/ciphermap` at tag `v0.8.1`. Copy that single file into any repository to use it; if you run your own fork, change `CIPHERMAP_REPO` to point at it.
3. **Render (free):** New → Web Service → connect the repo → Docker → Free. Under **Environment**, add `CLIENT_IP_HEADER=x-forwarded-for`.
4. **Fly.io:** `fly launch --no-deploy`, make sure `internal_port = 8000`, set `fly secrets set CLIENT_IP_HEADER=fly-client-ip`, then `fly deploy`.
5. **Smoke test:** visit `/health` (expect `{"status":"ok"}`), scan cloudflare.com, then try `127.0.0.1` (expect a refusal).

Run **one instance only**. The rate limits are kept in memory, so two instances would each allow the full quota.

---

## 12. Known limits (say these out loud; don't let a client discover them)

- Python code is analysed with the AST. Other languages only get line-level pattern matching (comment lines are skipped). For JVM/Go depth, point clients to CBOMkit.
- The scan covers public TLS, code and AWS KMS/ACM. It does **not** cover internal mTLS, SSH, HSMs, databases or vendor integrations, and the report says so.
- The TLS probe shows what the server chooses when offered `X25519MLKEM768`. It does not test every client type.
- The web app's limits are per process. Use Cloudflare rate-limiting rules if traffic grows.

## 13. Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError: pqc_tiers` | Run commands from inside the project folder, with the venv active. |
| `Name or service not known` | DNS or network problem. Try another domain or another network. |
| Every domain shows `PQC: UNKNOWN` | A corporate proxy or antivirus is intercepting TLS. Try a different network. |
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| Web app returns 429 | You hit a rate limit. Wait 60 seconds. |
| Report PDF has no colours | In the print dialog, turn on "Background graphics". |
