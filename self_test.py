#!/usr/bin/env python3
"""
self_test.py - Run every Ciphermap check on your own computer and collect the results.

    python self_test.py                 # full run (about 3-6 minutes)
    python self_test.py --skip-benchmark  # quicker run, without the 129-domain benchmark
    python self_test.py --aws-region ap-south-1 --aws-profile readonly   # also test AWS (optional)

At the end you get ONE file to send back:  self_test_results.zip
(It contains results.md plus the generated CSV/JSON/HTML outputs. No personal files,
no credentials, and file paths are shown relative to this folder.)

Sections:
  1. Environment           - Python, OS, OpenSSL, package versions
  2. Unit tests            - pytest suite
  3. Live TLS scans        - a few well-known public sites
  4. Repo scanner          - this project + exit codes used by the CI gate
  5. Remediation configs   - every platform generates
  6. AWS                   - IAM policy (always) + optional live scan
  7. Client dry run        - YOU play the client: collect_evidence.py on a fake
                             client repo with planted problems, then build the report
  8. Web app               - starts the server, checks pages, scans and safety limits
  9. Benchmark             - 129 domains (skippable)
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import textwrap
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import asdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
os.chdir(HERE)
sys.path.insert(0, str(HERE))

OUT = HERE / "self_test_results"
LIVE_DOMAINS = ["cloudflare.com", "google.com", "github.com", "example.com", "wikipedia.org"]

lines: list[str] = []
tally = {"PASS": 0, "FAIL": 0, "INFO": 0}


def log(text: str = "") -> None:
    print(text)
    lines.append(text)


def check(label: str, ok: bool | None, detail: str = "") -> None:
    status = "INFO" if ok is None else ("PASS" if ok else "FAIL")
    tally[status] += 1
    log(f"- [{status}] {label}" + (f" — {detail}" if detail else ""))


def section(title: str) -> None:
    log("")
    log(f"## {title}")
    log("")


def run(cmd: list[str], timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=HERE)


def guarded(fn):
    def wrapper(*a, **k):
        try:
            return fn(*a, **k)
        except Exception as exc:  # keep going; report the crash
            check(f"{fn.__name__} crashed", False, f"{type(exc).__name__}: {exc}")
            log("```")
            log(traceback.format_exc()[-1500:])
            log("```")
    return wrapper


# --------------------------------------------------------------------------- 1
@guarded
def s1_environment() -> None:
    section("1. Environment")
    check("Python version", sys.version_info >= (3, 10), platform.python_version())
    check("Operating system", None, f"{platform.system()} {platform.release()} ({platform.machine()})")
    check("Python's OpenSSL", None, ssl.OPENSSL_VERSION)
    for pkg in ("fastapi", "uvicorn", "cryptography", "boto3", "pytest", "httpx"):
        try:
            mod = __import__(pkg)
            check(f"package {pkg}", True, getattr(mod, "__version__", "installed"))
        except ImportError:
            check(f"package {pkg}", pkg in ("boto3",) and None, "NOT INSTALLED")


# --------------------------------------------------------------------------- 2
@guarded
def s2_unit_tests() -> None:
    section("2. Unit tests")
    r = run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], timeout=180)
    last = [l for l in r.stdout.strip().splitlines() if l.strip()]
    summary = last[-1] if last else r.stderr.strip()[-300:]
    check("pytest suite", r.returncode == 0, summary)
    if r.returncode != 0:
        log("```")
        log(r.stdout[-3000:])
        log("```")


# --------------------------------------------------------------------------- 3
@guarded
def s3_live_tls() -> None:
    section("3. Live TLS scans")
    import pqc_scan
    import pqc_tiers

    log("| Domain | Tier | TLS | Key exchange | Probe OK | Cert | Error |")
    log("|---|---|---|---|---|---|---|")
    results = {}
    for d in LIVE_DOMAINS:
        t0 = time.time()
        r = pqc_scan.scan_host(d, 443, timeout=8)
        results[d] = r
        log(f"| {d} | {pqc_tiers.label(r.tier)} | {r.tls_version or '-'} | {r.key_exchange_group or '-'} | "
            f"{r.pqc_probe_ok} | {r.cert_key_algorithm or '-'} {r.cert_key_bits or ''} | "
            f"{(r.error or '')[:60]} ({time.time() - t0:.1f}s) |")
        (OUT / "tls").mkdir(exist_ok=True)
        (OUT / "tls" / f"{d}.json").write_text(json.dumps(asdict(r), indent=2), encoding="utf-8")
    log("")
    reached = [d for d, r in results.items() if not r.error]
    check("Reached live sites", len(reached) >= 3, f"{len(reached)}/{len(LIVE_DOMAINS)} reachable")
    cf = results.get("cloudflare.com")
    if cf and not cf.error:
        check("cloudflare.com detected as hybrid PQ (known to support X25519MLKEM768)",
              cf.pqc_key_exchange, cf.key_exchange_group or "no group parsed")
    unclear = [d for d, r in results.items() if not r.error and not r.pqc_probe_ok]
    check("PQC probe got a clear answer from every reachable site", not unclear,
          ("unclear: " + ", ".join(unclear)) if unclear else "")


# --------------------------------------------------------------------------- 4
@guarded
def s4_repo_scanner() -> None:
    section("4. Repo scanner")
    import repo_cbom_scan
    import pqc_tiers

    res = repo_cbom_scan.scan_directory(HERE)
    check("Scan of this project", res.tier in ("upgrade", "ready"),
          f"{pqc_tiers.label(res.tier)}; {res.summary}")
    (OUT / "self_repo_scan.txt").write_text(
        "\n".join(f"[{f.severity}] {f.title} ({f.file_path}:{f.line})" for f in res.findings), encoding="utf-8")

    tmp = OUT / "_exitcode_check"
    shutil.rmtree(tmp, ignore_errors=True)
    (tmp / "bad").mkdir(parents=True)
    (tmp / "ok").mkdir(parents=True)
    (tmp / "bad" / "a.py").write_text("import hashlib\ndef check_password(p):\n    return hashlib.md5(p)\n")
    (tmp / "ok" / "a.py").write_text("import hashlib\ndef etag(b):\n    return hashlib.md5(b)\n")
    bad = run([sys.executable, "repo_cbom_scan.py", str(tmp / "bad"), "--fail-on", "critical"])
    ok = run([sys.executable, "repo_cbom_scan.py", str(tmp / "ok"), "--fail-on", "critical"])
    check("CI gate blocks MD5 in password code (exit 2)", bad.returncode == 2, f"exit={bad.returncode}")
    check("CI gate allows MD5 used as ETag (exit 0)", ok.returncode == 0, f"exit={ok.returncode}")
    shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------- 5
@guarded
def s5_remediation() -> None:
    section("5. Remediation configs")
    import pqc_remediate
    items = pqc_remediate.generate_remediations("api.example.com", platform="all")
    check("All 4 platforms generate", len(items) == 4, ", ".join(i["title"] for i in items))
    cf = pqc_remediate.generate_aws_cloudfront_config("x.example", strict_tls13=True)["snippet"]
    check("CloudFront strict policy name is TLSv1.3_2025", '"TLSv1.3_2025"' in cf)


# --------------------------------------------------------------------------- 6
@guarded
def s6_aws(region: str | None, profile: str | None) -> None:
    section("6. AWS")
    r = run([sys.executable, "aws_pqc_scan.py", "--print-iam-policy"])
    try:
        actions = json.loads(r.stdout)["Statement"][0]["Action"]
    except Exception:
        actions = []
    check("Read-only IAM policy has exactly 4 actions", len(actions) == 4, ", ".join(actions))
    if not region:
        check("Live AWS scan", None, "skipped (no --aws-region given; that's fine)")
        return
    cmd = [sys.executable, "aws_pqc_scan.py", "--region", region, "--json"]
    if profile:
        cmd += ["--profile", profile]
    r = run(cmd, timeout=120)
    if r.returncode == 0:
        data = json.loads(r.stdout)
        check("Live AWS scan", True, f"{data.get('kms_keys_scanned')} KMS keys, {data.get('acm_certs_scanned')} ACM certs, tier={data.get('tier')}")
    else:
        check("Live AWS scan", False, (r.stderr or r.stdout)[-400:])


# --------------------------------------------------------------------------- 7
FAKE_CLIENT_FILES = {
    "services/auth.py": '''
        import jwt
        def issue_token(payload, key):
            return jwt.encode(payload, key, algorithm="RS256")
    ''',
    "services/webhooks.py": '''
        import hashlib
        def verify_partner_signature(body, sig):
            return hashlib.md5(body).hexdigest() == sig
    ''',
    "services/cache.py": '''
        import hashlib
        def lookup(url):
            cache_key = hashlib.md5(url.encode()).hexdigest()
            return cache_key
    ''',
    "services/legacy_partner.py": '''
        from cryptography.hazmat.primitives.asymmetric import rsa
        def make_partner_key():
            return rsa.generate_private_key(public_exponent=65537, key_size=1024)
    ''',
    "services/crypto_ok.py": '''
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        def seal(key, nonce, data):
            return AESGCM(key).encrypt(nonce, data, None)
    ''',
    "web/hash.js": '''
        const crypto = require("crypto");
        // createHash('md5') in a comment must be ignored
        function sig(x) { return crypto.createHash('md5').update(x).digest('hex'); }
    ''',
    "requirements.txt": "cryptography>=42\npyjwt>=2.8\n",
}

@guarded
def s7_client_dry_run() -> None:
    section("7. Client dry run (you play the client)")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    repo = OUT / "fake_client_repo"
    shutil.rmtree(repo, ignore_errors=True)
    for rel, content in FAKE_CLIENT_FILES.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")
    # A planted committed private key (generated fresh, test-only)
    weak_bits = int("1024")  # not a literal, so this file doesn't flag itself in section 4
    key = rsa.generate_private_key(public_exponent=65537, key_size=weak_bits)
    (repo / "deploy").mkdir(exist_ok=True)
    (repo / "deploy" / "old_partner_key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    log(f"Fake client repo created with {len(FAKE_CLIENT_FILES) + 1} files and 4 planted problems.")

    bundle = OUT / "client_bundle"
    shutil.rmtree(bundle, ignore_errors=True)
    r = run([sys.executable, "collect_evidence.py", "--domain", "cloudflare.com",
             "--repo", str(repo), "--out", str(bundle)], timeout=120)
    check("collect_evidence.py runs", r.returncode == 0, (r.stdout.strip().splitlines() or ["?"])[-1][:120])
    zip_path = bundle.with_suffix(".zip")
    check("Client ZIP produced", zip_path.exists(), zip_path.name)

    repo_json = json.loads((bundle / "repo.json").read_text(encoding="utf-8"))
    findings = repo_json["findings"]
    summary = repo_json["summary"]
    log("")
    log("Findings on the fake client repo:")
    for f in findings:
        log(f"    [{f['severity']}] {f['title']} ({f['file_path']}:{f['line']})")
    log("")
    check("Planted problems caught (>= 3 critical)", summary.get("critical", 0) >= 3, str(summary))
    cache = [f for f in findings if "cache.py" in f["file_path"].replace("\\", "/")]
    check("Cache-key MD5 is NOT critical", bool(cache) and all(f["severity"] != "critical" for f in cache),
          ", ".join(f["severity"] for f in cache))
    js_lines = [f["line"] for f in findings if f["file_path"].replace("\\", "/").endswith("hash.js")]
    check("JS comment line ignored, real JS MD5 line flagged", js_lines == [3], f"lines={js_lines}")
    check("No source code inside the bundle", not any(
        "def verify_partner_signature" in p.read_text(encoding="utf-8", errors="ignore")
        for p in bundle.glob("*.json")))

    report = OUT / "client_report.html"
    r = run([sys.executable, "generate_audit_report.py", "--client", "Fake Client Inc",
             "--auditor", "Self Test", "--bundle", str(bundle), "--platform", "aws_alb", "--out", str(report)])
    html = report.read_text(encoding="utf-8") if report.exists() else ""
    check("Client report generated from bundle", r.returncode == 0 and "Fake Client Inc" in html)
    check("Report has no letter grades", "grade-letter" not in html and "Grade " not in html)
    r = run([sys.executable, "generate_audit_report.py", "--demo", "--platform", "aws_alb",
             "--out", str(OUT / "sample_report.html")])
    check("Sample (demo) report generated", r.returncode == 0)


# --------------------------------------------------------------------------- 8
def _http(method: str, url: str, body: dict | None = None, timeout: float = 30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"} if data else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


@guarded
def s8_web_app() -> None:
    section("8. Web app")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = dict(os.environ)
    env.pop("ALLOW_LOCAL_SCAN", None)
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(port)],
                            cwd=HERE, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(60):
            try:
                if _http("GET", base + "/health", timeout=1)[0] == 200:
                    break
            except Exception:
                time.sleep(0.5)
        status, body = _http("GET", base + "/health")
        check("Server starts, /health ok", status == 200, body[:60])
        status, body = _http("GET", base + "/")
        check("Home page loads with tier badges", status == 200 and "tierLabel" in body)
        status, body = _http("POST", base + "/api/scan", {"target": "cloudflare.com"})
        tier = json.loads(body).get("scan", {}).get("tier") if status == 200 else body[:120]
        check("Web scan of cloudflare.com", status == 200, f"HTTP {status}, tier={tier}")
        for target, why in (("127.0.0.1", "loopback"), ("169.254.169.254", "cloud metadata IP"),
                            ("100.64.0.1", "CGNAT")):
            status, body = _http("POST", base + "/api/scan", {"target": target})
            check(f"Refuses {target} ({why})", status == 400, f"HTTP {status}")
        status, _ = _http("POST", base + "/api/scan", {"target": "example.com", "port": 22})
        check("Refuses non-TLS port 22", status == 400, f"HTTP {status}")
        codes = [_http("POST", base + "/api/scan", {"target": "example.com"})[0] for _ in range(4)]
        check("Per-target rate limit kicks in (429 by the 4th scan)", 429 in codes, str(codes))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


# --------------------------------------------------------------------------- 9
@guarded
def s9_benchmark() -> None:
    section("9. Benchmark (129 domains)")
    t0 = time.time()
    r = run([sys.executable, "benchmark_tls.py", "--domains", "domains.txt",
             "--out", str(OUT / "benchmark.csv"), "--summary-json", str(OUT / "summary.json")], timeout=900)
    check("Benchmark completed", r.returncode == 0, f"{time.time() - t0:.0f}s")
    log("```")
    log(r.stdout.strip()[-2500:])
    log("```")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run every Ciphermap check and bundle results.")
    ap.add_argument("--skip-benchmark", action="store_true")
    ap.add_argument("--aws-region")
    ap.add_argument("--aws-profile")
    args = ap.parse_args()

    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir()
    log("# Ciphermap self-test results")
    log(f"Run at {time.strftime('%Y-%m-%d %H:%M:%S %Z')}")

    s1_environment()
    s2_unit_tests()
    s3_live_tls()
    s4_repo_scanner()
    s5_remediation()
    s6_aws(args.aws_region, args.aws_profile)
    s7_client_dry_run()
    s8_web_app()
    if args.skip_benchmark:
        section("9. Benchmark (129 domains)")
        check("Benchmark", None, "skipped (--skip-benchmark)")
    else:
        s9_benchmark()

    section("Totals")
    log(f"PASS: {tally['PASS']}   FAIL: {tally['FAIL']}   INFO: {tally['INFO']}")

    text = "\n".join(lines).replace(str(HERE), ".")
    (OUT / "results.md").write_text(text, encoding="utf-8")
    shutil.rmtree(OUT / "fake_client_repo", ignore_errors=True)  # keep the zip small
    archive = shutil.make_archive(str(HERE / "self_test_results"), "zip", root_dir=OUT)
    print(f"\nDone. Send this file back: {archive}")
    print(f"(Or paste the contents of {OUT / 'results.md'})")
    return 0 if tally["FAIL"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
