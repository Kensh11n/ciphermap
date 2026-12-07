#!/usr/bin/env python3
"""
pqc_scan.py - Lightweight External TLS & Post-Quantum Cryptography (PQC) Scanner
Outputs a human-readable PQC readiness tier or OWASP CycloneDX v1.6 CBOM JSON.

Risk tiers (see pqc_tiers.py): PQ-Ready, Upgrade Recommended, Action Required,
Fix Now, Unknown. No letter grades are used.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import socket
import ssl
import struct
import sys
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa

import pqc_tiers

# Named TLS groups (IANA TLS Supported Groups)
NAMED_GROUPS = {
    0x0017: "secp256r1 (P-256)",
    0x0018: "secp384r1 (P-384)",
    0x0019: "secp521r1 (P-521)",
    0x001D: "x25519",
    0x001E: "x448",
    0x11EC: "X25519MLKEM768",         # NIST FIPS 203 Hybrid (IANA standard)
    0x6399: "X25519Kyber768Draft00",  # Legacy draft hybrid
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
}

PQC_KEY_EXCHANGE_GROUPS = {0x11EC, 0x6399, 0x0200, 0x0201, 0x0202}


@dataclass
class Finding:
    severity: str  # "critical", "warning", "info", "pass"
    code: str
    title: str
    detail: str
    recommendation: str


@dataclass
class ScanResult:
    host: str
    port: int
    scanned_at: str
    tls_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    cipher_bits: Optional[int] = None
    key_exchange_group: Optional[str] = None
    pqc_key_exchange: bool = False
    cert_subject: Optional[str] = None
    cert_issuer: Optional[str] = None
    cert_not_before: Optional[str] = None
    cert_not_after: Optional[str] = None
    cert_days_remaining: Optional[int] = None
    cert_key_algorithm: Optional[str] = None
    cert_key_bits: Optional[int] = None
    cert_sig_hash: Optional[str] = None
    cert_trusted: Optional[bool] = None
    pqc_probe_ok: bool = False
    tier: str = "unknown"
    risk_status: str = "Unknown"
    findings: list[Finding] = field(default_factory=list)
    error: Optional[str] = None


MLKEM_Q = 3329


def _random_mlkem768_encapsulation_key() -> bytes:
    """Return a *well-formed* ML-KEM-768 encapsulation key (1184 bytes).

    FIPS 203 requires servers to run a modulus check on the client's key:
    every 12-bit coefficient must be < q (3329). Purely random bytes fail that
    check, and OpenSSL >= 3.5 (i.e. every NGINX/HAProxy PQC deployment) aborts
    the handshake with illegal_parameter. We never complete the handshake, so
    the key does not need a matching private key; it only has to be valid.
    Layout: ByteEncode12(t_hat) for k=3 polynomials (3 * 384 bytes) || rho (32 bytes).
    """
    import secrets

    out = bytearray()
    for _ in range(3 * 256 // 2):
        a = secrets.randbelow(MLKEM_Q)
        b = secrets.randbelow(MLKEM_Q)
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    out += os.urandom(32)  # rho
    assert len(out) == 1184
    return bytes(out)


def _build_tls13_client_hello(host: str) -> bytes:
    """Build a minimal TLS 1.3 ClientHello offering X25519MLKEM768, X25519, and P-256."""
    random_bytes = os.urandom(32)
    session_id = os.urandom(32)

    cipher_suites = struct.pack(
        "!HHHH",
        0x1301,  # TLS_AES_128_GCM_SHA256
        0x1302,  # TLS_AES_256_GCM_SHA384
        0x1303,  # TLS_CHACHA20_POLY1305_SHA256
        0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    )

    extensions = b""

    # 1. server_name (SNI) extension (0x0000)
    host_bytes = host.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    extensions += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    # 2. supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    versions = struct.pack("!BHH", 4, 0x0304, 0x0303)
    extensions += struct.pack("!HH", 0x002B, len(versions)) + versions

    # 3. supported_groups (0x000a): X25519MLKEM768 (0x11ec), x25519 (0x001d), secp256r1 (0x0017)
    groups = struct.pack("!HHHH", 6, 0x11EC, 0x001D, 0x0017)
    extensions += struct.pack("!HH", 0x000A, len(groups)) + groups

    # 4. signature_algorithms (0x000d)
    sig_algs = struct.pack("!HHHHHH", 10, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805)
    extensions += struct.pack("!HH", 0x000D, len(sig_algs)) + sig_algs

    # 5. key_share (0x0033): X25519MLKEM768 (1216 bytes) + x25519 (32 bytes)
    x25519_share = struct.pack("!HH", 0x001D, 32) + os.urandom(32)
    # X25519MLKEM768 client share = ML-KEM-768 encapsulation key (1184) || X25519 public key (32)
    mlkem_hybrid_share = struct.pack("!HH", 0x11EC, 1216) + _random_mlkem768_encapsulation_key() + os.urandom(32)
    key_shares = mlkem_hybrid_share + x25519_share
    key_share_ext = struct.pack("!H", len(key_shares)) + key_shares
    extensions += struct.pack("!HH", 0x0033, len(key_share_ext)) + key_share_ext

    body = (
        struct.pack("!H", 0x0303)
        + random_bytes
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!H", len(cipher_suites))
        + cipher_suites
        + struct.pack("!BB", 1, 0)
        + struct.pack("!H", len(extensions))
        + extensions
    )

    handshake = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    record = struct.pack("!BHH", 22, 0x0301, len(handshake)) + handshake
    return record


def parse_server_hello_key_share(data: bytes) -> Optional[int]:
    """Parse a raw TLS record containing ServerHello and extract the selected key_share group ID."""
    if len(data) < 5:
        return None
    content_type, _, record_len = struct.unpack("!BHH", data[:5])
    if content_type != 22 or len(data) < 5 + record_len:
        return None

    hs = data[5 : 5 + record_len]
    if len(hs) < 4 or hs[0] != 2:
        return None

    hs_len = int.from_bytes(hs[1:4], "big")
    sh = hs[4 : 4 + hs_len]
    if len(sh) < 38:
        return None

    offset = 2 + 32
    sid_len = sh[offset]
    offset += 1 + sid_len
    if offset + 3 > len(sh):
        return None
    offset += 2 + 1

    if offset + 2 > len(sh):
        return None
    ext_total_len = struct.unpack("!H", sh[offset : offset + 2])[0]
    offset += 2
    ext_end = min(offset + ext_total_len, len(sh))

    while offset + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", sh[offset : offset + 4])
        offset += 4
        ext_data = sh[offset : offset + ext_len]
        offset += ext_len
        if ext_type == 0x0033 and len(ext_data) >= 2:
            return struct.unpack("!H", ext_data[:2])[0]
    return None


def _recv_first_record(sock: socket.socket, max_bytes: int = 16384 + 5) -> bytes:
    """Read exactly one complete TLS record (header + body).

    A ServerHello carrying an ML-KEM ciphertext is ~1.1 KB and is often split
    across several TCP segments, so a single recv() is NOT enough.
    """
    buf = b""
    while len(buf) < 5:
        chunk = sock.recv(5 - len(buf))
        if not chunk:
            return buf
        buf += chunk
    record_len = struct.unpack("!H", buf[3:5])[0]
    total = min(5 + record_len, max_bytes)
    while len(buf) < total:
        chunk = sock.recv(total - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def probe_pqc_key_exchange(
    host: str, port: int, timeout: float = 5.0, connect_ip: Optional[str] = None
) -> Optional[int]:
    """Send a raw TLS 1.3 ClientHello offering X25519MLKEM768 and return the server's chosen group ID.

    connect_ip: if given, connect to this already-validated IP (SNI still uses host).
    Returns None if the server did not answer with a parseable ServerHello.
    """
    try:
        with socket.create_connection((connect_ip or host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(_build_tls13_client_hello(host))
            resp = _recv_first_record(sock)
            return parse_server_hello_key_share(resp)
    except OSError:
        return None


def _cert_utc_dt(cert: x509.Certificate, attr: str) -> datetime.datetime:
    """Compatible with both cryptography <42 (naive UTC) and >=42 (*_utc attributes)."""
    dt = getattr(cert, f"{attr}_utc", None)
    if dt is not None:
        return dt
    naive = getattr(cert, attr)
    return naive.replace(tzinfo=datetime.timezone.utc)


def _extract_cert_details(der_cert: bytes) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der_cert)
    pub = cert.public_key()

    if isinstance(pub, rsa.RSAPublicKey):
        alg = "RSA"
        bits = pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        alg = f"ECDSA ({pub.curve.name})"
        bits = pub.curve.key_size
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        alg = "Ed25519"
        bits = 256
    elif isinstance(pub, ed448.Ed448PublicKey):
        alg = "Ed448"
        bits = 448
    elif isinstance(pub, dsa.DSAPublicKey):
        alg = "DSA"
        bits = pub.key_size
    else:
        alg = type(pub).__name__
        bits = None

    sig_hash = cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else "UNKNOWN"
    not_before = _cert_utc_dt(cert, "not_valid_before")
    not_after = _cert_utc_dt(cert, "not_valid_after")
    now = datetime.datetime.now(datetime.timezone.utc)
    days_left = (not_after - now).days

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_left,
        "key_algorithm": alg,
        "key_bits": bits,
        "sig_hash": sig_hash,
    }


def evaluate_posture(result: ScanResult) -> None:
    """Populate findings, tier and risk_status based on NIST IR 8547 / NSA CNSA 2.0."""
    findings: list[Finding] = []
    has_critical = False
    has_warning = False

    if result.tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        has_critical = True
        findings.append(Finding(
            severity="critical",
            code="WEAK_TLS_VERSION",
            title=f"Deprecated protocol negotiated ({result.tls_version})",
            detail="TLS 1.0/1.1 are deprecated and vulnerable to known attacks.",
            recommendation="Disable TLS 1.0/1.1 and enforce TLS 1.3 (with TLS 1.2 fallback only if required).",
        ))
    elif result.tls_version == "TLSv1.2":
        has_warning = True
        findings.append(Finding(
            severity="warning",
            code="TLS_1_2_ONLY",
            title="TLS 1.2 negotiated (TLS 1.3 required for PQC key exchange)",
            detail="Hybrid post-quantum key exchange (ML-KEM) requires TLS 1.3.",
            recommendation="Enable TLS 1.3 on your load balancer, CDN, or reverse proxy.",
        ))
    elif result.tls_version == "TLSv1.3":
        findings.append(Finding(
            severity="pass",
            code="TLS_1_3_ENABLED",
            title="TLS 1.3 supported",
            detail="Modern transport protocol required for post-quantum hybrid key exchange.",
            recommendation="Keep TLS 1.3 prioritized.",
        ))

    if result.pqc_key_exchange:
        findings.append(Finding(
            severity="pass",
            code="PQC_KEX_ACTIVE",
            title=f"Hybrid Post-Quantum Key Exchange active ({result.key_exchange_group})",
            detail="Protects session traffic against Harvest Now, Decrypt Later attacks.",
            recommendation="Monitor NIST FIPS 203 updates and maintain cryptographic agility.",
        ))
    elif result.pqc_probe_ok:
        findings.append(Finding(
            severity="info",
            code="NO_PQC_KEX",
            title="Classical key exchange (no hybrid post-quantum yet)",
            detail=(
                f"Server chose {result.key_exchange_group or 'a classical group'} even though X25519MLKEM768 was offered. "
                "This is still the norm on most of the internet, but recorded traffic could be decrypted by a future quantum computer."
            ),
            recommendation="Enable hybrid X25519MLKEM768 (FIPS 203) on your CDN, load balancer or reverse proxy during the next routine upgrade.",
        ))
    else:
        findings.append(Finding(
            severity="info",
            code="PQC_KEX_UNKNOWN",
            title="Post-quantum key exchange could not be determined",
            detail="The server did not return a parseable TLS 1.3 ServerHello to the PQC probe (TLS 1.2-only, middlebox, or timeout).",
            recommendation="Re-run the scan; if it persists, verify manually with: openssl s_client -connect HOST:443 -groups X25519MLKEM768",
        ))

    if result.cert_key_algorithm == "RSA" and (result.cert_key_bits or 0) < 2048:
        has_critical = True
        findings.append(Finding(
            severity="critical",
            code="RSA_UNDER_2048",
            title=f"Weak RSA key size ({result.cert_key_bits}-bit)",
            detail="RSA keys under 2048 bits are within reach of modern classical factoring attacks.",
            recommendation="Immediately rotate to RSA-2048/ECDSA P-256 now, and plan migration to ML-DSA (FIPS 204).",
        ))
    elif result.cert_key_algorithm and (
        result.cert_key_algorithm.startswith("RSA")
        or result.cert_key_algorithm.startswith("ECDSA")
        or result.cert_key_algorithm in ("Ed25519", "Ed448", "DSA")
    ):
        findings.append(Finding(
            severity="info",
            code="CLASSICAL_CERT_KEY",
            title=f"Classical certificate key ({result.cert_key_algorithm}, {result.cert_key_bits}-bit)",
            detail="Safe against classical computers today, but deprecated after 2030 under NIST IR 8547.",
            recommendation=(
                "No action needed today: public CAs and browsers do not yet issue/accept ML-DSA web certificates. "
                "Keep certificate issuance automated (ACME/ACM) so the swap is a config change when they do."
            ),
        ))

    if result.cert_sig_hash in ("SHA1", "MD5"):
        has_critical = True
        findings.append(Finding(
            severity="critical",
            code="WEAK_SIG_HASH",
            title=f"Deprecated certificate hash ({result.cert_sig_hash})",
            detail="SHA-1 and MD5 signatures are cryptographically broken.",
            recommendation="Re-issue the certificate with SHA-256 or stronger immediately.",
        ))

    if result.cert_days_remaining is not None and result.cert_days_remaining < 0:
        has_critical = True
        findings.append(Finding(
            severity="critical",
            code="CERT_EXPIRED",
            title="Certificate is expired",
            detail=f"Expired {-result.cert_days_remaining} days ago.",
            recommendation="Renew and deploy a valid certificate immediately.",
        ))

    if result.cipher_suite and "ECDHE" not in result.cipher_suite and "DHE" not in result.cipher_suite and result.tls_version != "TLSv1.3":
        has_critical = True
        findings.append(Finding(
            severity="critical",
            code="STATIC_RSA_KEX",
            title=f"Static RSA key exchange ({result.cipher_suite})",
            detail="Lacks forward secrecy; compromised private keys decrypt all past recorded traffic.",
            recommendation="Disable static RSA cipher suites and require ECDHE or TLS 1.3.",
        ))

    result.findings = findings

    if has_critical:
        result.tier = "fix_now"
        result.risk_status = "Broken or deprecated TLS/certificate configuration"
    elif result.pqc_key_exchange and result.tls_version == "TLSv1.3":
        result.tier = "ready"
        result.risk_status = "Hybrid post-quantum key exchange active"
    elif result.tls_version == "TLSv1.3":
        result.tier = "upgrade"
        result.risk_status = "Modern classical TLS 1.3; hybrid PQC not yet enabled"
    elif has_warning:
        result.tier = "action"
        result.risk_status = "TLS 1.2-only; TLS 1.3 needed before PQC is possible"
    else:
        result.tier = "upgrade"
        result.risk_status = "Classical TLS"


def _connect_and_inspect(
    host: str, port: int, timeout: float, verify_cert: bool, connect_ip: Optional[str] = None
) -> tuple[str | None, tuple | None, bytes | None]:
    ctx = ssl.create_default_context()
    if not verify_cert:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")

    with socket.create_connection((connect_ip or host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return ssock.version(), ssock.cipher(), ssock.getpeercert(binary_form=True)


def scan_host(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    verify_cert: bool = True,
    connect_ip: Optional[str] = None,
) -> ScanResult:
    """Scan a target host:port for TLS configuration, certificate details, and PQC key exchange.

    connect_ip: when set (the web app always sets it), every socket connects to this
    pre-validated IP instead of re-resolving `host`. This closes the DNS-rebinding
    SSRF gap between validation and connection. SNI / cert checks still use `host`.
    """
    res = ScanResult(
        host=host,
        port=port,
        scanned_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    )

    try:
        try:
            tls_version, cipher, der_cert = _connect_and_inspect(host, port, timeout, verify_cert=verify_cert, connect_ip=connect_ip)
            res.cert_trusted = verify_cert
        except ssl.SSLError:
            # Fallback to unverified @SECLEVEL=0 so we can still inspect weak RSA-1024 or self-signed certs
            if not verify_cert:
                raise
            tls_version, cipher, der_cert = _connect_and_inspect(host, port, timeout, verify_cert=False, connect_ip=connect_ip)
            res.cert_trusted = False

        res.tls_version = tls_version
        if cipher:
            res.cipher_suite = cipher[0]
            res.cipher_bits = cipher[2]
        if der_cert:
            cert_info = _extract_cert_details(der_cert)
            res.cert_subject = cert_info["subject"]
            res.cert_issuer = cert_info["issuer"]
            res.cert_not_before = cert_info["not_before"]
            res.cert_not_after = cert_info["not_after"]
            res.cert_days_remaining = cert_info["days_remaining"]
            res.cert_key_algorithm = cert_info["key_algorithm"]
            res.cert_key_bits = cert_info["key_bits"]
            res.cert_sig_hash = cert_info["sig_hash"]
    except Exception as exc:
        res.error = str(exc)
        res.tier = "unknown"
        res.risk_status = "Connection / TLS error (no conclusion drawn)"
        return res

    group_id = probe_pqc_key_exchange(host, port, timeout=timeout, connect_ip=connect_ip)
    if group_id is not None:
        res.pqc_probe_ok = True
        res.key_exchange_group = NAMED_GROUPS.get(group_id, f"0x{group_id:04x}")
        res.pqc_key_exchange = group_id in PQC_KEY_EXCHANGE_GROUPS

    evaluate_posture(res)
    return res


def to_cyclonedx_cbom(res: ScanResult) -> dict[str, Any]:
    """Convert a ScanResult into an OWASP CycloneDX v1.6 Cryptography Bill of Materials (CBOM)."""
    components: list[dict[str, Any]] = []

    if res.tls_version:
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"protocol-{res.host}:{res.port}",
            "name": f"{res.tls_version} ({res.cipher_suite or 'unknown'})",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": res.tls_version.replace("TLSv", ""),
                    "cipherSuites": [{"name": res.cipher_suite}] if res.cipher_suite else [],
                },
            },
        })

    if res.key_exchange_group:
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"kex-{res.host}:{res.port}",
            "name": res.key_exchange_group,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "kem" if res.pqc_key_exchange else "key-agree",
                    "nistQuantumSecurityLevel": 3 if res.pqc_key_exchange else 0,
                },
            },
        })

    if res.cert_key_algorithm:
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"cert-{res.host}:{res.port}",
            "name": f"X.509 Certificate ({res.cert_key_algorithm} {res.cert_key_bits}-bit)",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": res.cert_subject,
                    "issuerName": res.cert_issuer,
                    "notValidBefore": res.cert_not_before,
                    "notValidAfter": res.cert_not_after,
                    "signatureAlgorithmRef": res.cert_sig_hash,
                },
            },
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": res.scanned_at,
            "component": {
                "type": "application",
                "name": f"{res.host}:{res.port}",
            },
            "properties": [
                {"name": "pqc:tier", "value": res.tier},
                {"name": "pqc:riskStatus", "value": res.risk_status},
            ],
        },
        "components": components,
    }


def print_report(res: ScanResult) -> None:
    print(f"\n=== PQC Readiness Report: {res.host}:{res.port} ===")
    if res.error:
        print(f"Error: {res.error}")
        return
    print(f"Risk Tier:         {pqc_tiers.label(res.tier)} ({res.risk_status})")
    print(f"TLS Version:       {res.tls_version}")
    print(f"Cipher Suite:      {res.cipher_suite} ({res.cipher_bits} bits)")
    print(f"Key Exchange:      {res.key_exchange_group or 'Unknown / TLS 1.2'} (PQC: {'YES' if res.pqc_key_exchange else ('NO' if res.pqc_probe_ok else 'UNKNOWN')})")
    print(f"Certificate Key:   {res.cert_key_algorithm} ({res.cert_key_bits}-bit), Sig Hash: {res.cert_sig_hash}")
    print(f"Cert Expires In:   {res.cert_days_remaining} days ({res.cert_not_after})")
    print("\nFindings:")
    for f in res.findings:
        tag = f.severity.upper().ljust(8)
        print(f"  [{tag}] {f.title}")
        print(f"             -> {f.recommendation}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan a TLS endpoint for PQC readiness and generate a CycloneDX CBOM.")
    parser.add_argument("host", help="Target hostname (e.g., example.com)")
    parser.add_argument("--port", type=int, default=443, help="Target port (default: 443)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Socket timeout in seconds")
    parser.add_argument("--insecure", action="store_true", help="Skip certificate trust verification")
    parser.add_argument("--json", action="store_true", help="Output raw scan JSON")
    parser.add_argument("--cbom", action="store_true", help="Output OWASP CycloneDX v1.6 CBOM JSON")
    args = parser.parse_args()

    result = scan_host(args.host, port=args.port, timeout=args.timeout, verify_cert=not args.insecure)

    if args.cbom:
        print(json.dumps(to_cyclonedx_cbom(result), indent=2))
    elif args.json:
        print(json.dumps(asdict(result), indent=2))
    else:
        print_report(result)

    return 1 if result.error else 0


if __name__ == "__main__":
    sys.exit(main())
