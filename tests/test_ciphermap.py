"""Unit + local integration tests for Ciphermap. Run: python3 -m pytest -q"""
import io
import os
import socket
import ssl
import struct
import textwrap
import zipfile

import pytest

import app as webapp
import generate_audit_report
import pqc_remediate
import pqc_scan
import pqc_tiers
import repo_cbom_scan


# ---------------------------------------------------------------- repo scanner
def _scan_src(tmp_path, src: str, name: str = "mod.py"):
    (tmp_path / name).write_text(textwrap.dedent(src))
    return repo_cbom_scan.scan_directory(tmp_path)


def test_md5_in_security_context_is_critical(tmp_path):
    res = _scan_src(tmp_path, """
        import hashlib
        def verify_partner_signature(body, sig):
            return hashlib.md5(body).hexdigest() == sig
    """)
    sev = [f.severity for f in res.findings if f.code == "WEAK_HASH_MD5"]
    assert sev == ["critical"]
    assert res.tier == "fix_now"


def test_md5_cache_key_is_info(tmp_path):
    res = _scan_src(tmp_path, """
        import hashlib
        def build(url):
            cache_key = hashlib.md5(url.encode()).hexdigest()
            return cache_key
    """)
    assert [f.severity for f in res.findings if f.code == "WEAK_HASH_MD5"] == ["info"]
    assert res.tier == "ready"


def test_md5_usedforsecurity_false_is_info(tmp_path):
    res = _scan_src(tmp_path, """
        import hashlib as hl
        def f(b):
            return hl.md5(b, usedforsecurity=False)
    """)
    assert [f.severity for f in res.findings if f.code == "WEAK_HASH_MD5"] == ["info"]


def test_md5_unknown_context_needs_review(tmp_path):
    res = _scan_src(tmp_path, """
        import hashlib
        def process(data):
            return hashlib.md5(data).hexdigest()
    """)
    assert [f.severity for f in res.findings if f.code == "WEAK_HASH_MD5"] == ["warning"]
    assert res.tier == "action"


def test_comments_and_strings_do_not_trigger(tmp_path):
    res = _scan_src(tmp_path, """
        # hashlib.md5(b"x") in a comment
        msg = "hashlib.md5 RS256"
    """)
    assert not [f for f in res.findings if f.code.startswith("WEAK_HASH")]


def test_rsa_1024_is_critical(tmp_path):
    res = _scan_src(tmp_path, """
        from cryptography.hazmat.primitives.asymmetric import rsa
        k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    """)
    assert any(f.code == "RSA_UNDER_2048_CODE" and f.severity == "critical" for f in res.findings)


def test_cli_fail_on_exit_codes(tmp_path, monkeypatch, capsys):
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "w.py").write_text("import hashlib\ndef check_password(p):\n    return hashlib.md5(p)\n")
    monkeypatch.setattr("sys.argv", ["x", str(tmp_path / "bad"), "--fail-on", "critical"])
    assert repo_cbom_scan.main() == 2
    (tmp_path / "ok").mkdir()
    (tmp_path / "ok" / "c.py").write_text("import hashlib\ndef etag(b):\n    return hashlib.md5(b)\n")
    monkeypatch.setattr("sys.argv", ["x", str(tmp_path / "ok"), "--fail-on", "critical"])
    assert repo_cbom_scan.main() == 0


def test_repo_cbom_is_cyclonedx_16(tmp_path):
    res = _scan_src(tmp_path, "import hashlib\nhashlib.sha1(b'x')\n")
    cbom = repo_cbom_scan.to_cyclonedx_cbom(res)
    assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.6"
    assert {"name": "pqc:tier", "value": res.tier} in cbom["metadata"]["properties"]


# ---------------------------------------------------------------- TLS scanner
def test_recv_first_record_reassembles_fragments():
    a, b = socket.socketpair()
    body = b"\x02" + (1200).to_bytes(3, "big") + os.urandom(1200)
    record = struct.pack("!BHH", 22, 0x0303, len(body)) + body
    for i in range(0, len(record), 300):  # send in 300-byte fragments
        a.sendall(record[i:i + 300])
    got = pqc_scan._recv_first_record(b)
    a.close(); b.close()
    assert got == record


def test_local_server_end_to_end(local_tls_server):
    res = pqc_scan.scan_host("localhost", local_tls_server, timeout=3, verify_cert=False, connect_ip="127.0.0.1")
    assert res.error is None, res.error
    assert res.tls_version == "TLSv1.3"
    assert res.pqc_probe_ok
    if ssl.OPENSSL_VERSION_INFO >= (3, 5):
        assert res.key_exchange_group == "X25519MLKEM768"
        assert res.tier == "ready"
    else:
        assert res.tier == "upgrade"
    assert res.tier in pqc_tiers.TIERS


def test_classical_tls13_is_upgrade_not_failing():
    r = pqc_scan.ScanResult(host="h", port=443, scanned_at="t", tls_version="TLSv1.3",
                            cipher_suite="TLS_AES_128_GCM_SHA256", key_exchange_group="x25519",
                            pqc_probe_ok=True, cert_key_algorithm="RSA", cert_key_bits=2048,
                            cert_sig_hash="SHA256", cert_days_remaining=50)
    pqc_scan.evaluate_posture(r)
    assert r.tier == "upgrade"
    assert all(f.severity != "critical" for f in r.findings)


def test_unreachable_host_is_unknown_not_fail():
    res = pqc_scan.scan_host("localhost", 1, timeout=1, connect_ip="127.0.0.1")
    assert res.error and res.tier == "unknown"


# ---------------------------------------------------------------- web app security
@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "100.64.0.1",
    "0.0.0.0", "::1", "::ffff:127.0.0.1", "fd00::1", "224.0.0.1", "198.18.0.1",
])
def test_ssrf_blocks_non_public(ip, monkeypatch):
    monkeypatch.delenv("ALLOW_LOCAL_SCAN", raising=False)
    with pytest.raises(ValueError):
        webapp.validate_public_target(ip)


def test_ssrf_returns_pinned_ip_for_hostname(monkeypatch):
    monkeypatch.delenv("ALLOW_LOCAL_SCAN", raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("1.1.1.1", 0))])
    assert webapp.validate_public_target("example.com") == "1.1.1.1"


def test_ssrf_rejects_if_any_record_private(monkeypatch):
    monkeypatch.delenv("ALLOW_LOCAL_SCAN", raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [
        (2, 1, 6, "", ("1.1.1.1", 0)), (2, 1, 6, "", ("127.0.0.1", 0))])
    with pytest.raises(ValueError):
        webapp.validate_public_target("rebind.example")


def test_scan_endpoint_connects_to_pinned_ip(monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.delenv("ALLOW_LOCAL_SCAN", raising=False)
    webapp._request_log.clear()
    calls = {}
    monkeypatch.setattr(webapp, "validate_public_target", lambda h: "93.184.216.34")

    def fake_scan(host, port, timeout, verify, connect_ip):
        calls.update(host=host, connect_ip=connect_ip)
        r = pqc_scan.ScanResult(host=host, port=port, scanned_at="t", tls_version="TLSv1.3", pqc_probe_ok=True)
        pqc_scan.evaluate_posture(r)
        return r

    monkeypatch.setattr(pqc_scan, "scan_host", fake_scan)
    client = TestClient(webapp.app)
    resp = client.post("/api/scan", json={"target": "example.com"})
    assert resp.status_code == 200, resp.text
    assert calls == {"host": "example.com", "connect_ip": "93.184.216.34"}
    assert resp.json()["scan"]["tier"] == "upgrade"


def test_scan_endpoint_rejects_odd_ports():
    from fastapi.testclient import TestClient
    webapp._request_log.clear()
    resp = TestClient(webapp.app).post("/api/scan", json={"target": "example.com", "port": 22})
    assert resp.status_code == 400


def test_client_ip_header(monkeypatch):
    from starlette.requests import Request
    monkeypatch.setattr(webapp, "CLIENT_IP_HEADER", "x-forwarded-for")
    scope = {"type": "http", "headers": [(b"x-forwarded-for", b"6.6.6.6, 203.0.113.9")], "client": ("10.0.0.1", 1)}
    assert webapp.get_client_ip(Request(scope)) == "203.0.113.9"
    monkeypatch.setattr(webapp, "CLIENT_IP_HEADER", "")
    assert webapp.get_client_ip(Request(scope)) == "10.0.0.1"


def test_rate_limits(monkeypatch):
    webapp._request_log.clear()
    monkeypatch.setattr(webapp, "_PER_TARGET_MAX", 2)
    webapp._check_rate_limit("1.2.3.4", "a.com")
    webapp._check_rate_limit("5.6.7.8", "a.com")
    with pytest.raises(webapp.HTTPException):
        webapp._check_rate_limit("9.9.9.9", "a.com")


def test_zip_slip_blocked(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../evil.py", "x")
    with pytest.raises(ValueError):
        webapp.safe_extract_zip(buf.getvalue(), tmp_path)


# ---------------------------------------------------------------- remediation + report
def test_cloudfront_snippet_consistent():
    loose = pqc_remediate.generate_aws_cloudfront_config("a.example", strict_tls13=False)["snippet"]
    strict = pqc_remediate.generate_aws_cloudfront_config("a.example", strict_tls13=True)["snippet"]
    assert '"TLSv1.2_2021"' in loose and "TLS 1.3 only" not in loose.split("minimum_protocol_version")[0].split("TLSv1.2_2021 =")[0]
    assert '"TLSv1.3_2025"' in strict
    assert "TLS1.3_2025" not in loose + strict  # wrong spelling must not appear


def test_demo_report_has_no_letter_grade_and_is_labelled_sample():
    tls, repo, aws = generate_audit_report._build_demo_inputs()
    html = generate_audit_report.render_audit_report_html("Acme Fintech", tls, repo, aws, is_sample=True)
    assert "grade-letter" not in html and "Grade " not in html
    assert "Sample report" in html
    assert "not an audit opinion or attestation" in html
    assert "hand directly to auditors" not in html
    assert "Fix Now" in html


def test_report_accepts_legacy_grade_json():
    html = generate_audit_report.render_audit_report_html("X", tls_data={"host": "h", "grade": "C", "findings": []})
    assert "Upgrade Recommended" in html


def test_regex_rules_skip_comment_lines(tmp_path):
    (tmp_path / "ci.yml").write_text("# never use DES/3DES/RC4 here\nrun: echo ok\n")
    (tmp_path / "a.js").write_text("// createHash('md5') is banned\nconst x = 1;\n")
    res = repo_cbom_scan.scan_directory(tmp_path)
    assert not res.findings


def test_prose_mentioning_mldsa_is_not_a_pqc_pass(tmp_path):
    res = _scan_src(tmp_path, 'rec = "Plan migration to ML-DSA (FIPS 204) later."\nGROUP = "X25519MLKEM768"\n')
    passes = [f for f in res.findings if f.code == "PQC_PRIMITIVE_DETECTED"]
    assert len(passes) == 1 and passes[0].algorithm == "X25519MLKEM768"


def test_mlkem_key_passes_fips203_modulus_check():
    ek = pqc_scan._random_mlkem768_encapsulation_key()
    assert len(ek) == 1184
    t = ek[:1152]
    for i in range(0, len(t), 3):
        a = t[i] | ((t[i + 1] & 0x0F) << 8)
        b = (t[i + 1] >> 4) | (t[i + 2] << 4)
        assert a < 3329 and b < 3329


def test_js_and_java_patterns_match_quoted_calls(tmp_path):
    (tmp_path / "a.js").write_text(
        "const c = require('crypto');\n"
        "c.createHash('md5').update(x);\n"
        "c.generateKeyPairSync('rsa', { modulusLength: 1024 });\n")
    (tmp_path / "B.java").write_text('MessageDigest md = MessageDigest.getInstance("SHA-1");\n')
    res = repo_cbom_scan.scan_directory(tmp_path)
    codes = {(f.file_path, f.code) for f in res.findings}
    assert ("a.js", "WEAK_HASH_MD5") in codes
    assert ("a.js", "RSA_UNDER_2048_CODE") in codes
    assert ("B.java", "WEAK_HASH_SHA1") in codes


def test_flask_style_hmac_sha1_is_not_critical(tmp_path):
    """Regression: Flask's sessions.py (HMAC-SHA1 via itsdangerous) was flagged Fix Now."""
    (tmp_path / "sessions.py").write_text(
        "import hashlib\nfrom itsdangerous import URLSafeTimedSerializer\n"
        "def _lazy_sha1(string=b''):\n    return hashlib.sha1(string)\n")
    res = repo_cbom_scan.scan_directory(tmp_path)
    sev = [f.severity for f in res.findings if f.code == "WEAK_HASH_SHA1"]
    assert sev == ["info"] and res.tier != "fix_now"


def test_path_alone_does_not_escalate(tmp_path):
    (tmp_path / "auth").mkdir()
    (tmp_path / "auth" / "util.py").write_text("import hashlib\ndef digest(b):\n    return hashlib.md5(b)\n")
    res = repo_cbom_scan.scan_directory(tmp_path)
    assert [f.severity for f in res.findings if f.code == "WEAK_HASH_MD5"] == ["warning"]
    assert all("\\\\" not in f.file_path for f in res.findings)


def test_sha1_signature_and_password_are_critical(tmp_path):
    (tmp_path / "s.py").write_text(
        "import hashlib\ndef sign_document(b):\n    return hashlib.sha1(b)\n"
        "def store_password(p):\n    return hashlib.sha1(p)\n")
    res = repo_cbom_scan.scan_directory(tmp_path)
    assert [f.severity for f in res.findings if f.code == "WEAK_HASH_SHA1"] == ["critical", "critical"]


def test_report_skips_edge_snippets_when_already_pq():
    tls = {"host": "x.example", "tls_version": "TLSv1.3", "pqc_key_exchange": True, "tier": "ready", "findings": []}
    html = generate_audit_report.render_audit_report_html("X", tls_data=tls, platform="aws_alb")
    assert "No edge change needed" in html and "aws_lb_listener" not in html


def test_pem_header_strings_without_body_are_not_keys(tmp_path):
    (tmp_path / "Util.java").write_text(
        'String s = "-----BEGIN PRIVATE KEY-----\\n";\n'
        'pem = pem.replace("-----BEGIN PRIVATE KEY-----", "");\n')
    res = repo_cbom_scan.scan_directory(tmp_path)
    assert not [f for f in res.findings if f.code == "COMMITTED_PRIVATE_KEY"]


def test_embedded_key_in_code_string_is_found(tmp_path):
    # The key is generated at runtime: no key material, not even a fragment, is committed to the repo.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    pem = _rsa.generate_private_key(public_exponent=65537, key_size=1024).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    body = pem.decode().splitlines()[1]
    (tmp_path / "insecurity.ts").write_text(f"const k = '-----BEGIN RSA PRIVATE KEY-----\\r\\n{body}'\n")
    res = repo_cbom_scan.scan_directory(tmp_path)
    assert [f.severity for f in res.findings if f.code == "COMMITTED_PRIVATE_KEY"] == ["critical"]


def test_cipher_enum_is_review_not_critical(tmp_path):
    (tmp_path / "tls.js").write_text("tls.BulkCipherAlgorithm = {\n  rc4: 0,\n  des3: 1,\n  aes: 2\n};\n")
    res = repo_cbom_scan.scan_directory(tmp_path)
    assert {f.severity for f in res.findings if f.code == "WEAK_CIPHER_DES_RC4"} == {"warning"}


def test_hybrid_mlkem_file_ecc_is_pass(tmp_path):
    (tmp_path / "kex_mlkem.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import x25519\n"
        "NAME = 'mlkem768x25519-sha256'\n"
        "def start():\n    return x25519.X25519PrivateKey.generate()\n")
    res = repo_cbom_scan.scan_directory(tmp_path)
    assert not [f for f in res.findings if f.code == "QUANTUM_VULNERABLE_ECC"]


def test_endpoint_check_explain_and_render():
    import endpoint_check
    aws = pqc_scan.ScanResult(host="api.x", port=443, scanned_at="t", tls_version="TLSv1.3",
                              key_exchange_group="x25519", pqc_probe_ok=True, cert_issuer="CN=Amazon RSA 2048 M01")
    old = pqc_scan.ScanResult(host="app.x", port=443, scanned_at="t", tls_version="TLSv1.2")
    assert "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" in endpoint_check.explain(aws)[2]
    assert endpoint_check.explain(old)[0] == "bad"
    html = endpoint_check.render("x", "X Inc", "Me", [("api.x", aws), ("app.x", old)])
    assert "Prepared at your request" in html and "12.3.3" in html


def test_branding_is_ciphermap():
    import endpoint_check
    tls, repo, aws = generate_audit_report._build_demo_inputs()
    report = generate_audit_report.render_audit_report_html("Acme Fintech", tls, repo, aws, is_sample=True)
    old = pqc_scan.ScanResult(host="app.x", port=443, scanned_at="t", tls_version="TLSv1.2")
    check = endpoint_check.render("x", "X Inc", "Me", [("app.x", old)])
    for text in (report, check, webapp.app.title, webapp.UI_HTML):
        assert "PQC Radar" not in text and "PQCRadar" not in text
    assert "Generated with Ciphermap" in report and "Generated with Ciphermap" in check
    assert "<title>Ciphermap" in webapp.UI_HTML
    assert webapp.app.title.startswith("Ciphermap")
