#!/usr/bin/env python3
"""
repo_cbom_scan.py - AST-Powered Code, Certificate & Dependency CBOM Scanner
Uses Python's built-in `ast` module for zero-false-positive static analysis on .py files
(resolving import aliases, keyword/positional args, and simple constants), paired with
multi-language rules for JS/TS/Go/Java/configs, PEM cert/key inspection, and dependency
manifest scanning. Outputs OWASP CycloneDX v1.6 CBOM JSON.
"""

from __future__ import annotations

import argparse
import ast
import datetime
import json
import os
import re
import sys
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

import pqc_tiers

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa

SKIP_DIRS = {
    ".git",
    ".ciphermap",
    ".pqc-radar",  # name used before v0.8.1
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".next",
    ".idea",
    ".vscode",
    "vendor",
}

CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".go", ".java", ".kt", ".cs", ".rb", ".php", ".rs",
    ".c", ".h", ".cpp", ".hpp",
    ".conf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".env", ".tf",
}

CERT_EXTENSIONS = {".pem", ".crt", ".cer", ".key", ".pub"}

MAX_FILE_BYTES = 1_000_000  # 1 MB per file guard

QUANTUM_VULNERABLE_JWT_ALGS = {
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512",
    "PS256", "PS384", "PS512",
}


@dataclass
class RepoFinding:
    severity: str       # "critical", "warning", "info", "pass"
    code: str
    algorithm: str
    primitive: str      # e.g., "hash", "pke", "signature", "key-agree", "ae", "kem", "protocol", "secret"
    asset_type: str     # "algorithm", "certificate", "related-crypto-material", "protocol", "library"
    quantum_safe: bool
    title: str
    file_path: str
    line: Optional[int]
    recommendation: str


@dataclass
class RepoScanResult:
    target_path: str
    scanned_at: str
    files_scanned: int = 0
    crypto_libraries: list[dict[str, str]] = field(default_factory=list)
    findings: list[RepoFinding] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)
    tier: str = "ready"
    risk_status: str = "No Quantum-Vulnerable Assets Found"


# Multi-language regex rules (used for non-Python files and SyntaxError fallback)
CODE_RULES: list[tuple[str, str, str, str, bool, str, re.Pattern[str], str]] = [
    (
        "WEAK_HASH_MD5",
        "warning",
        "MD5",
        "hash",
        False,
        "MD5 usage (review: security-relevant or checksum/cache key?)",
        re.compile(r"(?:\bhashlib\.md5\b|\bMD5\.new\b|\bcreateHash\(\s*['\"]md5['\"]|\bcrypto/md5\b|\bMessageDigest\.getInstance\(\s*['\"]MD5['\"])", re.IGNORECASE),
        "If MD5 protects integrity/authenticity (signatures, passwords, tokens, HMAC), replace with SHA-256+. If it is only a checksum, ETag or cache key, document it as non-security use.",
    ),
    (
        "WEAK_HASH_SHA1",
        "warning",
        "SHA-1",
        "hash",
        False,
        "SHA-1 usage (review: security-relevant or checksum/cache key?)",
        re.compile(r"(?:\bhashlib\.sha1\b|\bSHA1\.new\b|\bcreateHash\(\s*['\"]sha1['\"]|\bcrypto/sha1\b|\bMessageDigest\.getInstance\(\s*['\"]SHA-?1['\"])", re.IGNORECASE),
        "If SHA-1 protects integrity/authenticity, replace with SHA-256+. Git object IDs, cache keys and legacy checksums can be documented as non-security use.",
    ),
    (
        "WEAK_CIPHER_DES_RC4",
        "warning",
        "DES/3DES/RC4",
        "block-cipher",
        False,
        "DES/3DES/RC4 reference (review: actual use, or only a name/enum?)",
        re.compile(r"\b(?:DES3|ARC4|RC4|DESede|createCipheriv\(\s*['\"](?:des|rc4))", re.IGNORECASE),
        "If this cipher is actually used, migrate to AES-256-GCM or ChaCha20-Poly1305 now. If it is only listed (enum, cipher-suite table), confirm it cannot be negotiated.",
    ),
    (
        "RSA_UNDER_2048_CODE",
        "critical",
        "RSA-1024",
        "pke",
        False,
        "Weak RSA key size (<2048 bits) in code",
        re.compile(r"(?:key_size\s*=\s*(?:512|768|1024)\b|modulusLength\s*:\s*(?:512|768|1024)\b|rsa\.GenerateKey\([^,]+,\s*(?:512|768|1024)\s*\)|\.initialize\(\s*(?:512|768|1024)\s*\))", re.IGNORECASE),
        "Immediately increase RSA key size to at least 2048 bits (or ECDSA P-256) and plan migration to ML-KEM/ML-DSA.",
    ),
    (
        "WEAK_TLS_CONFIG",
        "critical",
        "TLSv1.0/1.1",
        "protocol",
        False,
        "Deprecated TLS protocol version enabled in config/code",
        re.compile(r"\b(?:SSLv3|TLSv1(?:\.0|\.1)?(?!\.\d)|PROTOCOL_TLSv1(?:_1)?|ssl_protocols[^;\n]*\bTLSv1(?:\.1)?\b)"),
        "Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.3 (minimum TLS 1.2).",
    ),
    (
        "QUANTUM_VULNERABLE_RSA",
        "warning",
        "RSA",
        "pke",
        False,
        "Quantum-vulnerable RSA usage detected",
        re.compile(r"\b(?:rsa\.generate_private_key|generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"]|rsa\.GenerateKey|KeyPairGenerator\.getInstance\(\s*['\"]RSA['\"]|RSAPublicKey|RSA_PKCS1)(?!\w)", re.IGNORECASE),
        "Inventory for post-2030 deprecation under NIST IR 8547; plan migration to ML-KEM (FIPS 203) or ML-DSA (FIPS 204).",
    ),
    (
        "QUANTUM_VULNERABLE_ECC",
        "warning",
        "ECC/ECDSA/ECDH",
        "signature",
        False,
        "Quantum-vulnerable elliptic-curve cryptography detected",
        re.compile(r"\b(?:ec\.generate_private_key|SECP256R1|SECP384R1|Ed25519|X25519|elliptic\.P256|ecdsa\.GenerateKey|generateKeyPair(?:Sync)?\(\s*['\"]ec['\"])(?!\w)"),
        "Safe classically today, but deprecated after 2030 under NIST IR 8547; build crypto-agility for ML-DSA/ML-KEM.",
    ),
    (
        "QUANTUM_VULNERABLE_JWT",
        "warning",
        "JWT Asymmetric (RS/ES/PS)",
        "signature",
        False,
        "Quantum-vulnerable asymmetric JWT signing algorithm",
        re.compile(r"['\"](?:RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS384|PS512)['\"]"),
        "Track token-signing keys in your CBOM and ensure your identity provider supports future ML-DSA rotation.",
    ),
    (
        "SYMMETRIC_AES_256",
        "info",
        "AES-256",
        "ae",
        True,
        "Quantum-resistant symmetric encryption (AES-256 / ChaCha20)",
        re.compile(r"\b(?:AES-?256-?GCM|AESGCM|ChaCha20Poly1305|aes-256-gcm)\b", re.IGNORECASE),
        "AES-256 and ChaCha20-Poly1305 remain quantum-resistant (CNSA 2.0 aligned).",
    ),
    (
        "PQC_PRIMITIVE_DETECTED",
        "pass",
        "NIST PQC (ML-KEM/ML-DSA/SLH-DSA)",
        "kem",
        True,
        "Post-Quantum Cryptography algorithm detected",
        re.compile(r"\b(?:ML-?KEM|ML-?DSA|SLH-?DSA|X25519MLKEM768|FIPS[\s_-]?20[345]|liboqs|oqs\.KeyEncapsulation|CRYSTALS-?(?:Kyber|Dilithium))\b", re.IGNORECASE),
        "Verify parameters match finalized NIST FIPS 203/204/205 standards.",
    ),
]

PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
# A real key has a base64 body right after the header: on the next line(s) of a PEM
# file, or after an escaped "\n" / "\r\n" inside a code string. Code that only builds or
# strips PEM headers (e.g. "-----BEGIN PRIVATE KEY-----" + base64(der)) has no body.
PRIVATE_KEY_WITH_BODY = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
    r"(?:\s|\\r|\\n)*[A-Za-z0-9+/]{40,}"
)

KNOWN_CRYPTO_DEPS: dict[str, tuple[str, str]] = {
    "cryptography": ("Python", "Core Python cryptographic library (check version for PQC support)"),
    "pycryptodome": ("Python", "Python cryptographic primitives library"),
    "pyopenssl": ("Python", "OpenSSL wrapper for Python"),
    "pyjwt": ("Python", "JWT signing/verification library"),
    "python-jose": ("Python", "JOSE/JWT implementation"),
    "liboqs-python": ("Python", "Open Quantum Safe (NIST PQC) Python bindings"),
    "jsonwebtoken": ("Node.js", "JWT signing/verification library"),
    "node-forge": ("Node.js", "Pure-JS TLS and PKI library"),
    "jose": ("Node.js", "JOSE/JWT library"),
    "bcryptjs": ("Node.js", "Password hashing library"),
    "bouncycastle": ("Java", "Java cryptographic provider (supports FIPS 203/204/205 in recent releases)"),
    "golang.org/x/crypto": ("Go", "Go supplementary cryptography packages"),
    "cloudflare/circl": ("Go", "Cloudflare Interoperable Reusable Cryptographic Library (PQC-capable)"),
}


# Context words are matched against the names of the enclosing functions/classes and the
# variables the result is assigned to. File paths are deliberately NOT used to escalate:
# "sessions.py" or "auth/" says nothing about how one particular hash call is used.
_PASSWORD_CONTEXT = re.compile(r"(passw|pwd|credential)", re.IGNORECASE)
_SIGNATURE_CONTEXT = re.compile(r"(sign|signature|cert)", re.IGNORECASE)
_SECURITY_CONTEXT = re.compile(
    r"(passw|pwd|secret|token|sign|signature|auth|verify|credential|session|nonce|otp|apikey|api_key|crypt)",
    re.IGNORECASE,
)
# Words that suggest a weak hash is only a fingerprint (downgrade to info)
_NONSECURITY_CONTEXT = re.compile(
    r"(etag|cache|checksum|dedup|idempot|fingerprint|bucket|shard|partition|content_hash|file_hash|digest_key|cache_key|gravatar|md5sum)",
    re.IGNORECASE,
)
# Libraries whose presence in a file means hashes are most likely used inside HMAC
_HMAC_MARKERS = re.compile(r"(\bimport hmac\b|\bfrom hmac\b|\bhmac\.new\b|itsdangerous|\bHMAC\()")


def classify_weak_hash(
    alg: str,
    names: str,
    used_for_security_false: bool,
    hmac_in_file: bool = False,
) -> tuple[str, str, str]:
    """Return (severity, title_suffix, recommendation) for an MD5/SHA-1 call.

    names: enclosing function/class names + assignment targets (not the file path).

      usedforsecurity=False                         -> info
      cache/checksum/etag names                     -> info
      password names                                -> critical (fast hashes must never store passwords)
      MD5 with signing/token/auth names, no HMAC    -> critical
      SHA-1 with sign/verify/cert names, no HMAC    -> critical (SHA-1 signatures are collision-broken)
      used inside HMAC (hmac / itsdangerous)        -> info  (HMAC-MD5/SHA-1 are not broken; migrate opportunistically)
      other security names                          -> warning
      anything else                                 -> warning (human review)
    """
    if used_for_security_false:
        return ("info", "declared usedforsecurity=False",
                f"Non-security {alg} use is acceptable; keep it documented in the CBOM.")
    if _NONSECURITY_CONTEXT.search(names):
        return ("info", "apparently a checksum / cache key",
                f"Likely non-security {alg} use. Add usedforsecurity=False to make that explicit (Python 3.9+).")
    if _PASSWORD_CONTEXT.search(names):
        return ("critical", "in password-handling code",
                f"Never hash passwords with {alg}. Use a password KDF (Argon2id, scrypt or bcrypt) and rehash on next login.")
    if hmac_in_file:
        return ("info", "apparently used inside HMAC",
                f"HMAC-{alg} is not considered broken, but it is deprecated for new designs. "
                "Move to HMAC-SHA-256 the next time this code is touched; record it in the CBOM.")
    if alg == "MD5" and _SECURITY_CONTEXT.search(names):
        return ("critical", "in a security-relevant context",
                "Replace MD5 with SHA-256/SHA-3, or with HMAC-SHA-256 if a secret key is involved.")
    if alg == "SHA-1" and _SIGNATURE_CONTEXT.search(names):
        return ("critical", "in signing/verification code",
                "SHA-1 signatures are collision-broken. Use SHA-256 or stronger for signatures and certificates.")
    if _SECURITY_CONTEXT.search(names):
        return ("warning", "in security-related code; review",
                f"Check what this {alg} protects. Replace with SHA-256+ if it provides integrity or authenticity.")
    return ("warning", "review whether this is security-relevant",
            f"If {alg} protects integrity, authenticity or passwords, replace it with SHA-256+. "
            "If it is only a checksum/ETag/cache key, mark it usedforsecurity=False.")


class PythonCryptoASTVisitor(ast.NodeVisitor):
    """AST-based static analyzer for Python files: resolves imports, aliases, and simple constants."""

    def __init__(self, rel_path: str, hmac_in_file: bool = False) -> None:
        self.rel_path = rel_path
        self.hmac_in_file = hmac_in_file
        self.aliases: dict[str, str] = {}
        self.constants: dict[str, Any] = {}
        self.findings: list[RepoFinding] = []
        self._func_stack: list[str] = []
        self._assign_targets: list[str] = []

    # --- context tracking for weak-hash classification -------------------
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def _context(self) -> str:
        return " ".join([*self._func_stack, *self._assign_targets])

    def _weak_hash(self, node: ast.Call, alg: str, code: str, via: str) -> None:
        usf = any(
            kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant) and kw.value.value is False
            for kw in node.keywords
        )
        severity, suffix, rec = classify_weak_hash(alg, self._context(), usf, self.hmac_in_file)
        self._add(severity, code, alg, "hash", "algorithm", False, f"{alg} via {via} ({suffix})", node.lineno, rec)

    def _add(
        self,
        severity: str,
        code: str,
        algorithm: str,
        primitive: str,
        asset_type: str,
        quantum_safe: bool,
        title: str,
        line: int,
        recommendation: str,
    ) -> None:
        self.findings.append(RepoFinding(
            severity=severity,
            code=code,
            algorithm=algorithm,
            primitive=primitive,
            asset_type=asset_type,
            quantum_safe=quantum_safe,
            title=title,
            file_path=self.rel_path,
            line=line,
            recommendation=recommendation,
        ))

    def _resolve_expr(self, node: ast.AST) -> str:
        """Resolve an AST Name/Attribute chain through recorded import aliases."""
        parts: list[str] = []
        cur: ast.AST = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            base = self.aliases.get(cur.id, cur.id)
            parts.append(base)
            return ".".join(reversed(parts))
        return ""

    def _eval_const(self, node: Optional[ast.AST]) -> Any:
        """Evaluate literal constants or simple module-level constant references."""
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.constants:
            return self.constants[node.id]
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return [self._eval_const(elt) for elt in node.elts]
        return None

    def _get_arg(self, call: ast.Call, pos_idx: int, kw_name: str) -> Any:
        for kw in call.keywords:
            if kw.arg == kw_name:
                return self._eval_const(kw.value)
        if pos_idx < len(call.args):
            return self._eval_const(call.args[pos_idx])
        return None

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name
            self.aliases[local] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            local = alias.asname or alias.name
            full = f"{module}.{alias.name}" if module else alias.name
            self.aliases[local] = full
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        names: list[str] = []
        for t in node.targets:
            if isinstance(t, ast.Name):
                names.append(t.id)
            elif isinstance(t, ast.Attribute):
                names.append(t.attr)
            elif isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
                names.append(str(t.slice.value))
        self._assign_targets = names
        val = self._eval_const(node.value)
        if val is not None:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.constants[target.id] = val
                    # Detect explicit PQC TLS group configuration constants (e.g., GROUP = "X25519MLKEM768")
                    # Only identifier-like strings ("X25519MLKEM768", "ML-DSA-65") count as
                    # configuration; prose that merely mentions ML-DSA must not.
                    if isinstance(val, str) and len(val) <= 40 and " " not in val.strip():
                        upper_val = val.upper()
                        if any(tok in upper_val for tok in ("X25519MLKEM768", "ML-KEM", "ML_KEM", "ML-DSA", "ML_DSA", "SLH-DSA")):
                            self._add(
                                "pass", "PQC_PRIMITIVE_DETECTED", val, "kem", "algorithm", True,
                                f"Post-Quantum Cryptography identifier configured ({val})",
                                node.lineno,
                                "Verify parameters match finalized NIST FIPS 203/204/205 standards.",
                            )
                        elif upper_val in ("AES-256-GCM", "CHACHA20-POLY1305"):
                            self._add(
                                "info", "SYMMETRIC_AES_256", val, "ae", "algorithm", True,
                                f"Quantum-resistant symmetric cipher configured ({val})",
                                node.lineno,
                                "AES-256-GCM and ChaCha20-Poly1305 remain quantum-resistant (CNSA 2.0 aligned).",
                            )
        self.generic_visit(node)
        self._assign_targets = []

    def visit_Call(self, node: ast.Call) -> None:
        fqn = self._resolve_expr(node.func)
        line = node.lineno

        # 1. Weak hashes: hashlib.md5 / hashlib.sha1 / hashlib.new("md5"|"sha1") / Crypto.Hash.MD5|SHA1
        if fqn in ("hashlib.md5", "Crypto.Hash.MD5.new", "Cryptodome.Hash.MD5.new"):
            self._weak_hash(node, "MD5", "WEAK_HASH_MD5", fqn)
        elif fqn in ("hashlib.sha1", "Crypto.Hash.SHA1.new", "Cryptodome.Hash.SHA1.new", "Crypto.Hash.SHA.new"):
            self._weak_hash(node, "SHA-1", "WEAK_HASH_SHA1", fqn)
        elif fqn == "hashlib.new":
            alg_arg = self._get_arg(node, 0, "name")
            if isinstance(alg_arg, str) and alg_arg.lower() in ("md5", "sha1", "sha-1"):
                is_md5 = alg_arg.lower() == "md5"
                self._weak_hash(
                    node,
                    "MD5" if is_md5 else "SHA-1",
                    "WEAK_HASH_MD5" if is_md5 else "WEAK_HASH_SHA1",
                    f"hashlib.new('{alg_arg}')",
                )

        # 2. Broken symmetric ciphers: DES / DES3 / ARC4 / RC4
        elif any(fqn.endswith(suf) for suf in (".DES.new", ".DES3.new", ".ARC4.new", "algorithms.TripleDES", "algorithms.ARC4")):
            self._add(
                "critical", "WEAK_CIPHER_DES_RC4", fqn.split(".")[-2] if "." in fqn else fqn, "block-cipher", "algorithm", False,
                f"Broken symmetric cipher used ({fqn})",
                line,
                "Migrate immediately to AES-256-GCM or ChaCha20-Poly1305.",
            )

        # 3. RSA key generation (cryptography or PyCryptodome)
        elif fqn in (
            "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
            "rsa.generate_private_key",
            "Crypto.PublicKey.RSA.generate",
            "Cryptodome.PublicKey.RSA.generate",
        ):
            if fqn.endswith(".generate"):
                key_size = self._get_arg(node, 0, "bits")
            else:
                key_size = self._get_arg(node, 1, "key_size")

            if isinstance(key_size, int) and key_size < 2048:
                self._add(
                    "critical", "RSA_UNDER_2048_CODE", f"RSA-{key_size}", "pke", "algorithm", False,
                    f"Weak RSA key size ({key_size}-bit) generated via {fqn}",
                    line,
                    "Immediately increase RSA key size to at least 2048 bits (or ECDSA P-256) and plan migration to ML-KEM/ML-DSA.",
                )
            else:
                bits_label = f"{key_size}-bit" if isinstance(key_size, int) else "unspecified bits"
                self._add(
                    "warning", "QUANTUM_VULNERABLE_RSA", f"RSA-{key_size or 'unknown'}", "pke", "algorithm", False,
                    f"Quantum-vulnerable RSA key generation ({bits_label}) via {fqn}",
                    line,
                    "Inventory for post-2030 deprecation under NIST IR 8547; plan migration to ML-KEM (FIPS 203) or ML-DSA (FIPS 204).",
                )

        # 4. Elliptic curve / Ed25519 / X25519 key generation
        elif fqn in (
            "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key",
            "ec.generate_private_key",
            "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate",
            "cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey.generate",
            "Ed25519PrivateKey.generate",
            "X25519PrivateKey.generate",
        ):
            self._add(
                "warning", "QUANTUM_VULNERABLE_ECC", "ECC/Ed25519/X25519", "signature", "algorithm", False,
                f"Quantum-vulnerable elliptic-curve key generation ({fqn})",
                line,
                "Safe classically today, but deprecated after 2030 under NIST IR 8547; build crypto-agility for ML-DSA/ML-KEM.",
            )

        # 5. Asymmetric JWT signing/verification (PyJWT / python-jose)
        elif fqn in ("jwt.encode", "jwt.decode", "jose.jwt.encode", "jose.jwt.decode"):
            alg = self._get_arg(node, 2, "algorithm")
            algs = self._get_arg(node, 2, "algorithms")
            candidates: list[str] = []
            if isinstance(alg, str):
                candidates.append(alg)
            if isinstance(algs, list):
                candidates.extend(a for a in algs if isinstance(a, str))
            matched = [a for a in candidates if a.upper() in QUANTUM_VULNERABLE_JWT_ALGS]
            if matched:
                self._add(
                    "warning", "QUANTUM_VULNERABLE_JWT", ",".join(matched), "signature", "algorithm", False,
                    f"Quantum-vulnerable asymmetric JWT algorithm ({', '.join(matched)}) in {fqn}",
                    line,
                    "Track token-signing keys in your CBOM and ensure your identity provider supports future ML-DSA rotation.",
                )

        # 6. Deprecated TLS versions in ssl.SSLContext(...)
        elif fqn == "ssl.SSLContext" and node.args:
            proto = self._resolve_expr(node.args[0])
            if any(bad in proto for bad in ("PROTOCOL_SSLv", "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1")):
                self._add(
                    "critical", "WEAK_TLS_CONFIG", proto, "protocol", "protocol", False,
                    f"Deprecated TLS protocol passed to ssl.SSLContext ({proto})",
                    line,
                    "Use ssl.create_default_context() or ssl.PROTOCOL_TLS_CLIENT with TLSVersion.TLSv1_3 / TLSv1_2.",
                )

        # 7. Quantum-resistant symmetric AEAD
        elif fqn.endswith("AESGCM") or fqn.endswith("ChaCha20Poly1305"):
            alg_name = fqn.split(".")[-1]
            self._add(
                "info", "SYMMETRIC_AES_256", alg_name, "ae", "algorithm", True,
                f"Quantum-resistant symmetric AEAD cipher used ({alg_name})",
                line,
                "AES-256-GCM and ChaCha20-Poly1305 remain quantum-resistant (CNSA 2.0 aligned).",
            )

        # 8. NIST PQC libraries (liboqs-python)
        elif fqn in ("oqs.KeyEncapsulation", "oqs.Signature"):
            pqc_alg = self._get_arg(node, 0, "alg_name") or fqn
            self._add(
                "pass", "PQC_PRIMITIVE_DETECTED", str(pqc_alg),
                "kem" if "KeyEncapsulation" in fqn else "signature",
                "algorithm", True,
                f"Post-Quantum Cryptography primitive instantiated ({pqc_alg})",
                line,
                "Verify parameters match finalized NIST FIPS 203/204/205 standards.",
            )

        self.generic_visit(node)


def _scan_python_ast(content: str, rel_path: str, findings: list[RepoFinding]) -> bool:
    """Parse Python source with ast; returns True on success, False if SyntaxError requires regex fallback."""
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return False

    visitor = PythonCryptoASTVisitor(rel_path, hmac_in_file=bool(_HMAC_MARKERS.search(content)))
    visitor.visit(tree)
    findings.extend(visitor.findings)
    return True


def _cert_utc_dt(cert: x509.Certificate, attr: str) -> datetime.datetime:
    dt = getattr(cert, f"{attr}_utc", None)
    if dt is not None:
        return dt
    return getattr(cert, attr).replace(tzinfo=datetime.timezone.utc)


def _scan_pem_content(text: str, rel_path: str, findings: list[RepoFinding]) -> None:
    for m in PRIVATE_KEY_WITH_BODY.finditer(text):
        idx = text.count("\n", 0, m.start()) + 1
        findings.append(RepoFinding(
            severity="critical",
            code="COMMITTED_PRIVATE_KEY",
            algorithm="Private Key Material",
            primitive="secret",
            asset_type="related-crypto-material",
            quantum_safe=False,
            title="Private key material detected in repository",
            file_path=rel_path,
            line=idx,
            recommendation="Remove private keys from source control immediately, rotate compromised keys, and use a secrets manager / KMS.",
        ))

    pem_blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        text,
        flags=re.DOTALL,
    )
    for block in pem_blocks:
        try:
            cert = x509.load_pem_x509_certificate(block.encode("ascii"))
        except Exception:
            continue

        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            alg, bits = "RSA", pub.key_size
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            alg, bits = f"ECDSA-{pub.curve.name}", pub.curve.key_size
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            alg, bits = "Ed25519", 256
        elif isinstance(pub, ed448.Ed448PublicKey):
            alg, bits = "Ed448", 448
        elif isinstance(pub, dsa.DSAPublicKey):
            alg, bits = "DSA", pub.key_size
        else:
            alg, bits = type(pub).__name__, 0

        sig_hash = cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else "UNKNOWN"
        not_after = _cert_utc_dt(cert, "not_valid_after")
        is_expired = not_after < datetime.datetime.now(datetime.timezone.utc)

        if alg == "RSA" and bits < 2048:
            findings.append(RepoFinding(
                severity="critical",
                code="CERT_RSA_UNDER_2048",
                algorithm=f"RSA-{bits}",
                primitive="signature",
                asset_type="certificate",
                quantum_safe=False,
                title=f"Weak RSA certificate ({bits}-bit) in repository",
                file_path=rel_path,
                line=1,
                recommendation="Replace immediately with RSA-2048/ECDSA P-256 and plan ML-DSA migration.",
            ))
        else:
            findings.append(RepoFinding(
                severity="warning",
                code="CERT_QUANTUM_VULNERABLE",
                algorithm=f"{alg}-{bits}",
                primitive="signature",
                asset_type="certificate",
                quantum_safe=False,
                title=f"Classical X.509 certificate ({alg}, {bits}-bit, {sig_hash})",
                file_path=rel_path,
                line=1,
                recommendation="Track in CBOM for post-2030 ML-DSA migration.",
            ))

        if sig_hash in ("SHA1", "MD5"):
            findings.append(RepoFinding(
                severity="critical",
                code="CERT_WEAK_HASH",
                algorithm=sig_hash,
                primitive="hash",
                asset_type="certificate",
                quantum_safe=False,
                title=f"Certificate signed with broken hash ({sig_hash})",
                file_path=rel_path,
                line=1,
                recommendation="Re-issue certificate using SHA-256 or stronger.",
            ))

        if is_expired:
            findings.append(RepoFinding(
                severity="critical",
                code="CERT_EXPIRED_IN_REPO",
                algorithm=f"{alg}-{bits}",
                primitive="signature",
                asset_type="certificate",
                quantum_safe=False,
                title="Expired X.509 certificate in repository",
                file_path=rel_path,
                line=1,
                recommendation="Remove or replace expired certificate.",
            ))


def _scan_dependencies(file_path: Path, rel_path: str, libs: list[dict[str, str]]) -> None:
    name = file_path.name.lower()
    if name not in ("requirements.txt", "pyproject.toml", "package.json", "go.mod", "pom.xml"):
        return

    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return

    seen = {(lib["name"], lib["file_path"]) for lib in libs}
    for dep, (ecosystem, note) in KNOWN_CRYPTO_DEPS.items():
        if re.search(rf"(?<![a-z0-9_-]){re.escape(dep)}(?![a-z0-9_-])", text):
            if (dep, rel_path) not in seen:
                libs.append({
                    "name": dep,
                    "ecosystem": ecosystem,
                    "file_path": rel_path,
                    "note": note,
                })
                seen.add((dep, rel_path))


_TEST_PATH = re.compile(
    r"(^|/)(tests?|testing|spec|specs|__tests__|fixtures?|testdata|examples?|docs?)(/|$)|(^|/)(test_[^/]+|[^/]+_test\.[a-z]+|conftest\.py)$",
    re.IGNORECASE,
)


def _downgrade_test_findings(result: "RepoScanResult") -> None:
    """Critical findings inside test/fixture/example/docs paths become warnings.

    Test suites routinely ship throwaway TLS keys and exercise legacy hashes on purpose
    (e.g. requests' tests/certs/*.key). They still get listed, so a human can confirm
    the material is not used in production, but they must not drive the overall tier.
    """
    for f in result.findings:
        if f.severity == "critical" and _TEST_PATH.search(f.file_path.replace("\\", "/")):
            f.severity = "warning"
            f.title = f"{f.title} [test/fixture path]"
            f.recommendation = "Test or example file: confirm this is not used in production. " + f.recommendation


def _grade_repo(result: RepoScanResult) -> None:
    _downgrade_test_findings(result)
    counts = {"critical": 0, "warning": 0, "info": 0, "pass": 0}
    for f in result.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    result.summary = counts

    review_codes = {"WEAK_HASH_MD5", "WEAK_HASH_SHA1"}
    needs_review = any(f.severity == "warning" and f.code in review_codes for f in result.findings)

    if counts["critical"] > 0:
        result.tier = "fix_now"
        result.risk_status = "Broken crypto in a security-relevant position, or committed private keys"
    elif needs_review:
        result.tier = "action"
        result.risk_status = "Weak hashes found that need a human review (security use vs checksum)"
    elif counts["warning"] > 0:
        result.tier = "upgrade"
        result.risk_status = (
            "Classical RSA/ECC in use (normal today); inventory for PQC migration"
            + (" - PQC already partly adopted" if counts["pass"] > 0 else "")
        )
    elif counts["pass"] > 0:
        result.tier = "ready"
        result.risk_status = "PQC primitives in use; no weak crypto found"
    else:
        result.tier = "ready"
        result.risk_status = "No quantum-vulnerable assets detected by static scan (coverage limits apply)"


_COMMENT_LINE = re.compile(r"^\s*(#|//|/\*|\*|--|;|<!--)")


_HYBRID_MARKER = re.compile(r"ml[-_]?kem|mlkem|kyber", re.IGNORECASE)


def _mark_hybrid_components(findings: list[RepoFinding], rel_path: str) -> None:
    """In a file that implements an ML-KEM hybrid (e.g. X25519MLKEM768, mlkem768x25519-sha256),
    the classical ECDH half is expected and correct, so report it as a PQC pass."""
    for f in findings:
        if f.file_path == rel_path and f.code == "QUANTUM_VULNERABLE_ECC":
            f.severity = "pass"
            f.code = "HYBRID_PQC_COMPONENT"
            f.quantum_safe = True
            f.title = f"{f.title} - classical half of a hybrid ML-KEM key exchange"
            f.recommendation = "Expected in a hybrid scheme: security holds if either X25519 or ML-KEM stays unbroken."


def scan_directory(target_dir: str | Path) -> RepoScanResult:
    """Walk a local directory and produce a RepoScanResult."""
    root = Path(target_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {target_dir}")

    result = RepoScanResult(
        target_path=str(root),
        scanned_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    )

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel_path = fpath.relative_to(root).as_posix()

            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue

            _scan_dependencies(fpath, rel_path, result.crypto_libraries)

            ext = fpath.suffix.lower()
            is_dockerfile = fname.lower() == "dockerfile" or fname.lower().startswith("dockerfile.")
            if ext not in CODE_EXTENSIONS and ext not in CERT_EXTENSIONS and not is_dockerfile:
                continue

            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            result.files_scanned += 1

            if ext in CERT_EXTENSIONS or "-----BEGIN " in content:
                _scan_pem_content(content, rel_path, result.findings)

            if ext == ".py":
                parsed_ok = _scan_python_ast(content, rel_path, result.findings)
                if parsed_ok:
                    if _HYBRID_MARKER.search(content):
                        _mark_hybrid_components(result.findings, rel_path)
                    continue

            if _HYBRID_MARKER.search(content):
                _mark_hybrid_components(result.findings, rel_path)

            if ext in CODE_EXTENSIONS or is_dockerfile:
                for line_no, line in enumerate(content.splitlines(), start=1):
                    if _COMMENT_LINE.match(line):
                        continue  # skip comment-only lines (docs, YAML/shell/JS/Java/Go comments)
                    for code, severity, alg, prim, qsafe, title, pattern, rec in CODE_RULES:
                        if pattern.search(line):
                            result.findings.append(RepoFinding(
                                severity=severity,
                                code=code,
                                algorithm=alg,
                                primitive=prim,
                                asset_type="protocol" if prim == "protocol" else "algorithm",
                                quantum_safe=qsafe,
                                title=title,
                                file_path=rel_path,
                                line=line_no,
                                recommendation=rec,
                            ))

    _grade_repo(result)
    return result


def to_cyclonedx_cbom(res: RepoScanResult) -> dict[str, Any]:
    """Convert a RepoScanResult into an OWASP CycloneDX v1.6 CBOM JSON document."""
    grouped: dict[tuple[str, str, str, bool], list[dict[str, Any]]] = {}
    for f in res.findings:
        key = (f.algorithm, f.primitive, f.asset_type, f.quantum_safe)
        occ: dict[str, Any] = {"location": f.file_path}
        if f.line is not None:
            occ["line"] = f.line
        grouped.setdefault(key, []).append(occ)

    components: list[dict[str, Any]] = []
    for idx, ((alg, prim, asset_type, qsafe), occurrences) in enumerate(sorted(grouped.items()), start=1):
        comp: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": f"repo-crypto-{idx}",
            "name": alg,
            "cryptoProperties": {
                "assetType": asset_type,
                "algorithmProperties": {
                    "primitive": prim,
                    "nistQuantumSecurityLevel": 3 if qsafe else 0,
                },
            },
            "evidence": {
                "occurrences": occurrences,
            },
        }
        components.append(comp)

    for idx, lib in enumerate(res.crypto_libraries, start=1):
        components.append({
            "type": "library",
            "bom-ref": f"crypto-lib-{idx}",
            "name": lib["name"],
            "description": lib["note"],
            "evidence": {
                "occurrences": [{"location": lib["file_path"]}],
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
                "name": Path(res.target_path).name,
            },
            "properties": [
                {"name": "pqc:tier", "value": res.tier},
                {"name": "pqc:riskStatus", "value": res.risk_status},
                {"name": "pqc:filesScanned", "value": str(res.files_scanned)},
            ],
        },
        "components": components,
    }


def merge_cboms(cboms: list[dict[str, Any]], app_name: str = "unified-system") -> dict[str, Any]:
    """Merge multiple CycloneDX v1.6 CBOMs (e.g., TLS + Repo + AWS) into one unified CBOM."""
    merged_components: list[dict[str, Any]] = []
    seen_refs: set[str] = set()

    for idx, cbom in enumerate(cboms, start=1):
        for comp in cbom.get("components", []):
            comp_copy = dict(comp)
            ref = comp_copy.get("bom-ref", f"asset-{idx}")
            if ref in seen_refs:
                ref = f"{ref}-{idx}"
                comp_copy["bom-ref"] = ref
            seen_refs.add(ref)
            merged_components.append(comp_copy)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "name": app_name,
            },
            "properties": [
                {"name": "pqc:mergedSources", "value": str(len(cboms))},
            ],
        },
        "components": merged_components,
    }


def print_report(res: RepoScanResult) -> None:
    print(f"\n=== Repository CBOM & PQC Report: {res.target_path} ===")
    print(f"Files Scanned:     {res.files_scanned}")
    print(f"Risk Tier:         {pqc_tiers.label(res.tier)} ({res.risk_status})")
    print(
        f"Findings:          {res.summary.get('critical', 0)} critical, "
        f"{res.summary.get('warning', 0)} warning, "
        f"{res.summary.get('info', 0)} info, "
        f"{res.summary.get('pass', 0)} pass"
    )
    if res.crypto_libraries:
        print("\nCryptographic Dependencies:")
        for lib in res.crypto_libraries:
            print(f"  - {lib['name']} ({lib['ecosystem']}) in {lib['file_path']}")
    if res.findings:
        print("\nFindings:")
        for f in res.findings:
            loc = f"{f.file_path}:{f.line}" if f.line else f.file_path
            print(f"  [{f.severity.upper().ljust(8)}] {f.title} ({loc})")
            print(f"             -> {f.recommendation}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan a local repo/directory for cryptographic assets and emit CycloneDX v1.6 CBOM JSON.")
    parser.add_argument("path", help="Path to local directory or cloned repository")
    parser.add_argument("--json", action="store_true", help="Output raw scan JSON")
    parser.add_argument("--cbom", action="store_true", help="Output OWASP CycloneDX v1.6 CBOM JSON")
    parser.add_argument("--cbom-out", type=Path, default=None, help="Optional file path to write CycloneDX v1.6 CBOM JSON")
    parser.add_argument(
        "--fail-on",
        choices=["none", "critical", "warning"],
        default="none",
        help="Exit with code 2 if findings at or above this severity exist (for CI/CD gates)",
    )
    args = parser.parse_args()

    result = scan_directory(args.path)

    if args.cbom_out:
        args.cbom_out.write_text(json.dumps(to_cyclonedx_cbom(result), indent=2), encoding="utf-8")

    if args.cbom:
        print(json.dumps(to_cyclonedx_cbom(result), indent=2))
    elif args.json:
        print(json.dumps(asdict(result), indent=2))
    else:
        print_report(result)

    if args.fail_on == "critical" and result.summary.get("critical", 0) > 0:
        return 2
    if args.fail_on == "warning" and (result.summary.get("critical", 0) > 0 or result.summary.get("warning", 0) > 0):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
