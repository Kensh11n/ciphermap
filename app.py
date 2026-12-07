#!/usr/bin/env python3
"""
app.py - Unified FastAPI Backend & Minimalist Web UI for Ciphermap
Modules:
  1. External TLS & Certificate Grader (pqc_scan.py)
  2. Code, Certificate & Dependency Repo Scanner (repo_cbom_scan.py)
  3. Read-Only AWS KMS & ACM Inventory + IAM Policy Generator (aws_pqc_scan.py)
  4. Unified CycloneDX v1.6 CBOM Merger

Run locally:
    pip install fastapi uvicorn cryptography python-multipart
    uvicorn app:app --reload
"""

from __future__ import annotations

import asyncio
import io
import ipaddress
import os
import re
import socket
import stat
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

import aws_pqc_scan
import pqc_scan
import pqc_tiers
import repo_cbom_scan

app = FastAPI(
    title="Ciphermap — Post-Quantum TLS & CBOM Scanner",
    version="0.8.0",
)

# ---------------------------------------------------------------------------
# Abuse controls (single-instance, in-memory).
# For multi-instance deployments put a real limiter (Redis, Cloudflare rules)
# in front; these limits reset on every restart.
# ---------------------------------------------------------------------------
_RATE_LIMIT_WINDOW = 60.0
_RATE_LIMIT_MAX = int(os.getenv("RATE_LIMIT_PER_MIN", "20"))          # per client IP
_GLOBAL_SCAN_MAX = int(os.getenv("GLOBAL_SCANS_PER_MIN", "120"))      # whole service
_PER_TARGET_MAX = int(os.getenv("SCANS_PER_TARGET_PER_MIN", "3"))     # same host
_request_log: dict[str, list[float]] = defaultdict(list)

# Which header carries the real client IP when running behind a proxy/CDN.
#   Fly.io      -> CLIENT_IP_HEADER=fly-client-ip
#   Cloudflare  -> CLIENT_IP_HEADER=cf-connecting-ip
#   Render/other-> CLIENT_IP_HEADER=x-forwarded-for  (right-most entry is used)
# Leave unset when running directly on your laptop.
CLIENT_IP_HEADER = os.getenv("CLIENT_IP_HEADER", "").strip().lower()

# Only standard TLS ports may be scanned from the public web app, so it cannot
# be used as a general-purpose port scanner against third parties.
ALLOWED_SCAN_PORTS = {443, 8443}

MAX_ZIP_BYTES = 15 * 1024 * 1024
MAX_EXTRACTED_BYTES = 40 * 1024 * 1024
MAX_EXTRACTED_FILES = 1500

GITHUB_URL_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
BRANCH_RE = re.compile(r"^[A-Za-z0-9_./-]{1,120}$")


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)


class GitHubRepoScanRequest(BaseModel):
    repo_url: str = Field(..., min_length=19, max_length=300)
    branch: Optional[str] = Field(default=None, max_length=120)


class MergeCbomRequest(BaseModel):
    app_name: str = Field(default="unified-system", min_length=1, max_length=120)
    cboms: list[dict[str, Any]]


def normalize_host_and_port(target: str, default_port: int = 443) -> tuple[str, int]:
    raw = target.strip()
    if not raw:
        raise ValueError("Please enter a domain name.")

    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or "").strip().rstrip(".")
    port = parsed.port or default_port

    if not host or len(host) > 253 or any(c.isspace() for c in host):
        raise ValueError("Invalid domain format.")
    return host, port


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for globally routable unicast addresses.

    `is_global` excludes private, loopback, link-local, CGNAT (100.64/10),
    0.0.0.0, documentation and reserved ranges. IPv4-mapped / NAT64-style
    IPv6 addresses are unwrapped first so ::ffff:127.0.0.1 cannot sneak through.
    """
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None:
            ip = ip.sixtofour
        elif ip.teredo is not None:
            return False
    return ip.is_global and not ip.is_multicast


def validate_public_target(host: str) -> str:
    """Resolve `host` once, reject it if ANY address is non-public, and return the
    IP the scanner must connect to. Pinning this IP (instead of letting the scanner
    re-resolve the hostname) closes the DNS-rebinding window."""
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None

    if os.getenv("ALLOW_LOCAL_SCAN") == "1":
        return str(literal) if literal else host

    if literal is not None:
        if not _is_public_ip(literal):
            raise ValueError("Scanning private, local or reserved network addresses is disabled.")
        return str(literal)

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc
    if not infos:
        raise ValueError(f"Could not resolve hostname '{host}'.")

    ips = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if not _is_public_ip(ip):
            raise ValueError("Scanning private, local or reserved network addresses is disabled.")
        ips.append(ip)

    # Prefer IPv4 for reachability from typical free hosting.
    ips.sort(key=lambda a: a.version)
    return str(ips[0])


def parse_github_repo_url(repo_url: str, branch: Optional[str] = None) -> tuple[str, str, Optional[str]]:
    match = GITHUB_URL_RE.match(repo_url.strip())
    if not match:
        raise ValueError("Only public GitHub URLs matching https://github.com/<owner>/<repo> are supported.")
    owner, repo = match.group(1), match.group(2)
    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError("Invalid GitHub repository path.")

    clean_branch = branch.strip() if branch else None
    if clean_branch:
        if ".." in clean_branch or not BRANCH_RE.match(clean_branch):
            raise ValueError("Invalid branch name.")
    return owner, repo, clean_branch


def safe_extract_zip(zip_bytes: bytes, dest_dir: Path) -> None:
    if len(zip_bytes) > MAX_ZIP_BYTES:
        raise ValueError(f"ZIP archive exceeds maximum allowed size ({MAX_ZIP_BYTES // (1024 * 1024)} MB).")

    dest_root = dest_dir.resolve()
    total_bytes = 0
    file_count = 0

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                unix_mode = member.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    continue
                member_path = (dest_root / member.filename).resolve()
                if not member_path.is_relative_to(dest_root):
                    raise ValueError(f"Unsafe archive path detected: {member.filename}")

                file_count += 1
                if file_count > MAX_EXTRACTED_FILES:
                    raise ValueError(f"Archive exceeds maximum file limit ({MAX_EXTRACTED_FILES} files).")

                member_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member, "r") as src, open(member_path, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > MAX_EXTRACTED_BYTES:
                            raise ValueError(
                                f"Uncompressed archive exceeds maximum limit ({MAX_EXTRACTED_BYTES // (1024 * 1024)} MB)."
                            )
                        dst.write(chunk)
    except zipfile.BadZipFile as exc:
        raise ValueError("Uploaded file is not a valid ZIP archive.") from exc


def _download_github_zip(owner: str, repo: str, branch: Optional[str] = None, timeout: float = 15.0) -> bytes:
    url = f"https://api.github.com/repos/{owner}/{repo}/zipball"
    if branch:
        url = f"{url}/{branch}"

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Ciphermap-CBOM-Scanner/0.8.1",
            "Accept": "application/vnd.github+json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            chunks: list[bytes] = []
            downloaded = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                downloaded += len(chunk)
                if downloaded > MAX_ZIP_BYTES:
                    raise ValueError(f"GitHub repository archive exceeds {MAX_ZIP_BYTES // (1024 * 1024)} MB limit.")
                chunks.append(chunk)
            return b"".join(chunks)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise ValueError("Repository or branch not found (ensure the GitHub repo is public).") from exc
        raise ValueError(f"GitHub API returned HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise ValueError(f"Could not reach GitHub: {exc.reason}") from exc


def _scan_zip_bytes(zip_bytes: bytes, label: str) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="pqc_repo_") as tmpdir:
        root = Path(tmpdir)
        safe_extract_zip(zip_bytes, root)
        res = repo_cbom_scan.scan_directory(root)
        res.target_path = label
        cbom = repo_cbom_scan.to_cyclonedx_cbom(res)
        cbom["metadata"]["component"]["name"] = label
        return {
            "scan": asdict(res),
            "cbom": cbom,
        }


def get_client_ip(request: Request) -> str:
    """Real client IP, honouring the platform's proxy header only when configured."""
    if CLIENT_IP_HEADER:
        raw = request.headers.get(CLIENT_IP_HEADER, "")
        if raw:
            # For X-Forwarded-For the right-most entry is the one added by the
            # trusted proxy in front of us; left-most values are client-controlled.
            candidate = raw.split(",")[-1].strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                pass
    return request.client.host if request.client else "unknown"


def _hit(bucket: str, limit: int, message: str) -> None:
    now = time.monotonic()
    timestamps = [t for t in _request_log.get(bucket, []) if now - t < _RATE_LIMIT_WINDOW]
    if len(timestamps) >= limit:
        _request_log[bucket] = timestamps
        raise HTTPException(status_code=429, detail=message)
    timestamps.append(now)
    _request_log[bucket] = timestamps


def _prune_rate_log() -> None:
    if len(_request_log) < 5000:
        return
    now = time.monotonic()
    for key in list(_request_log.keys()):
        if not any(now - t < _RATE_LIMIT_WINDOW for t in _request_log[key]):
            del _request_log[key]


def _check_rate_limit(client_ip: str, target: Optional[str] = None) -> None:
    _prune_rate_log()
    _hit(f"ip:{client_ip}", _RATE_LIMIT_MAX, "Rate limit exceeded. Please wait a minute and try again.")
    _hit("global", _GLOBAL_SCAN_MAX, "The service is busy. Please try again in a minute.")
    if target:
        _hit(f"target:{target.lower()}", _PER_TARGET_MAX, "This domain was scanned several times in the last minute. Please wait.")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/aws-policy")
async def api_aws_policy() -> JSONResponse:
    return JSONResponse(content=aws_pqc_scan.READ_ONLY_IAM_POLICY)


@app.post("/api/scan")
async def api_scan(payload: ScanRequest, request: Request) -> JSONResponse:
    client_ip = get_client_ip(request)

    try:
        host, port = normalize_host_and_port(payload.target, payload.port)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    local_mode = os.getenv("ALLOW_LOCAL_SCAN") == "1"
    if port not in ALLOWED_SCAN_PORTS and not local_mode:
        raise HTTPException(status_code=400, detail="Only ports 443 and 8443 can be scanned from the web app. Use the CLI for other ports.")

    _check_rate_limit(client_ip, target=host)

    try:
        connect_ip = await asyncio.to_thread(validate_public_target, host)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    result = await asyncio.to_thread(
        pqc_scan.scan_host,
        host,
        port,
        6.0,
        True,        # always verify certificates first; scan_host falls back to unverified only to inspect weak certs
        connect_ip,  # pinned, pre-validated IP (DNS-rebinding protection)
    )

    if result.error:
        raise HTTPException(status_code=502, detail=f"TLS scan failed: {result.error}")

    cbom: dict[str, Any] = pqc_scan.to_cyclonedx_cbom(result)
    return JSONResponse(content={"scan": asdict(result), "cbom": cbom})


@app.post("/api/scan-repo/upload")
async def api_scan_repo_upload(request: Request, file: UploadFile = File(...)) -> JSONResponse:
    client_ip = get_client_ip(request)
    _check_rate_limit(client_ip)

    filename = (file.filename or "uploaded-repo.zip").strip()
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Please upload a .zip archive of your repository.")

    raw = await file.read(MAX_ZIP_BYTES + 1)
    if len(raw) > MAX_ZIP_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"ZIP upload exceeds maximum allowed size ({MAX_ZIP_BYTES // (1024 * 1024)} MB).",
        )

    try:
        output = await asyncio.to_thread(_scan_zip_bytes, raw, filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return JSONResponse(content=output)


@app.post("/api/scan-repo/github")
async def api_scan_repo_github(payload: GitHubRepoScanRequest, request: Request) -> JSONResponse:
    client_ip = get_client_ip(request)
    _check_rate_limit(client_ip)

    try:
        owner, repo, branch = parse_github_repo_url(payload.repo_url, payload.branch)
        zip_bytes = await asyncio.to_thread(_download_github_zip, owner, repo, branch)
        label = f"{owner}/{repo}" + (f"@{branch}" if branch else "")
        output = await asyncio.to_thread(_scan_zip_bytes, zip_bytes, label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return JSONResponse(content=output)


@app.post("/api/merge-cbom")
async def api_merge_cbom(payload: MergeCbomRequest) -> JSONResponse:
    if not (1 <= len(payload.cboms) <= 20):
        raise HTTPException(status_code=400, detail="Provide between 1 and 20 CBOM documents to merge.")
    merged = repo_cbom_scan.merge_cboms(payload.cboms, app_name=payload.app_name)
    return JSONResponse(content=merged)


UI_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Ciphermap — Unified Post-Quantum & CBOM Scanner</title>
  <style>
    :root {
      --bg: #fafafa;
      --surface: #ffffff;
      --text: #111827;
      --muted: #6b7280;
      --border: #e5e7eb;
      --accent: #111827;
      --pass: #047857;
      --pass-bg: #ecfdf5;
      --warn: #b45309;
      --warn-bg: #fffbeb;
      --crit: #b91c1c;
      --crit-bg: #fef2f2;
      --info: #1d4ed8;
      --info-bg: #eff6ff;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    .wrap {
      max-width: 880px;
      margin: 0 auto;
      padding: 40px 20px 80px;
    }
    header { margin-bottom: 24px; }
    .eyebrow {
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--muted);
      margin-bottom: 8px;
    }
    h1 {
      font-size: 28px;
      font-weight: 700;
      letter-spacing: -0.02em;
      margin: 0 0 8px;
    }
    .subtitle {
      color: var(--muted);
      font-size: 15px;
      margin: 0;
    }
    .nav-tabs {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 22px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 12px;
    }
    .nav-tab {
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text);
      border-radius: 8px;
      padding: 8px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }
    .nav-tab.active {
      background: var(--accent);
      color: #fff;
      border-color: var(--accent);
    }
    .badge-count {
      display: inline-block;
      margin-left: 6px;
      padding: 1px 7px;
      border-radius: 999px;
      font-size: 11px;
      background: #e5e7eb;
      color: #111827;
    }
    .nav-tab.active .badge-count {
      background: rgba(255,255,255,0.2);
      color: #fff;
    }
    .panel { display: none; }
    .panel.active { display: block; }
    .scan-form {
      display: flex;
      gap: 10px;
      background: var(--surface);
      padding: 8px;
      border: 1px solid var(--border);
      border-radius: 10px;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.03);
      flex-wrap: wrap;
    }
    .scan-form input[type="text"],
    .scan-form input[type="url"] {
      flex: 1;
      min-width: 200px;
      border: none;
      outline: none;
      font-size: 15px;
      padding: 10px 12px;
      background: transparent;
      color: var(--text);
    }
    .scan-form button, .btn-primary {
      background: var(--accent);
      color: #fff;
      border: none;
      border-radius: 7px;
      padding: 10px 18px;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
    }
    .scan-form button:disabled { opacity: 0.5; cursor: wait; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 14px;
    }
    .split-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 14px;
    }
    .examples {
      margin-top: 10px;
      font-size: 13px;
      color: var(--muted);
    }
    .examples a {
      color: var(--text);
      text-decoration: underline;
      text-underline-offset: 2px;
      margin-right: 10px;
      cursor: pointer;
    }
    .error-box {
      margin-top: 16px;
      padding: 12px 16px;
      border-radius: 8px;
      background: var(--crit-bg);
      color: var(--crit);
      border: 1px solid #fecaca;
      font-size: 14px;
      display: none;
    }
    .summary-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 22px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
      margin-top: 20px;
    }
    .grade-wrap { display: flex; align-items: center; gap: 16px; }
    .tier-badge {
      min-width: 120px;
      padding: 10px 14px;
      border-radius: 10px;
      text-align: center;
      font-size: 13px;
      font-weight: 700;
      line-height: 1.25;
    }
    .tier-ready { background: var(--pass-bg); color: var(--pass); border: 1px solid #a7f3d0; }
    .tier-upgrade { background: var(--info-bg); color: var(--info); border: 1px solid #bfdbfe; }
    .tier-action { background: var(--warn-bg); color: var(--warn); border: 1px solid #fde68a; }
    .tier-fix_now { background: var(--crit-bg); color: var(--crit); border: 1px solid #fecaca; }
    .tier-unknown { background: #f1f5f9; color: #475569; border: 1px solid #e2e8f0; }
    .host-title { font-size: 17px; font-weight: 700; margin: 0 0 2px; word-break: break-word; }
    .risk-label { font-size: 14px; color: var(--muted); margin: 0; }
    .btn-secondary {
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 8px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }
    .btn-secondary:hover { background: #f3f4f6; }
    .metrics {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 12px;
      margin-top: 14px;
    }
    .metric {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }
    .metric-label { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
    .metric-val { font-size: 14px; font-weight: 600; word-break: break-word; }
    .finding {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
      margin-top: 10px;
    }
    .finding-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 6px; }
    .pill {
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      padding: 2px 8px;
      border-radius: 999px;
    }
    .pill-pass { background: var(--pass-bg); color: var(--pass); }
    .pill-warning { background: var(--warn-bg); color: var(--warn); }
    .pill-critical { background: var(--crit-bg); color: var(--crit); }
    .pill-info { background: var(--info-bg); color: var(--info); }
    .finding-title { font-size: 14px; font-weight: 600; }
    .finding-detail { font-size: 13px; color: var(--muted); margin: 0 0 6px; }
    .finding-rec { font-size: 13px; margin: 0; }
    pre.code-box {
      background: #0f172a;
      color: #e2e8f0;
      border-radius: 10px;
      padding: 14px 16px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      line-height: 1.55;
      overflow-x: auto;
      max-height: 360px;
    }
    .small-muted { font-size: 13px; color: var(--muted); }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="eyebrow">Ciphermap — Post-Quantum Readiness &amp; CBOM Suite</div>
      <h1>Audit TLS, codebases, and cloud keys for post-quantum readiness</h1>
      <p class="subtitle">Aligned with NIST IR 8547, FIPS 203/204/205, and OWASP CycloneDX v1.6 CBOM.</p>
    </header>

    <nav class="nav-tabs" id="mainNav">
      <button type="button" class="nav-tab active" data-tab="tls">1. External TLS</button>
      <button type="button" class="nav-tab" data-tab="repo">2. Code &amp; Repo</button>
      <button type="button" class="nav-tab" data-tab="aws">3. AWS KMS / ACM</button>
      <button type="button" class="nav-tab" data-tab="cbom">Unified CBOM <span class="badge-count" id="cbomCount">0</span></button>
    </nav>

    <!-- Panel 1: External TLS -->
    <section class="panel active" id="panel-tls">
      <form class="scan-form" id="tlsForm">
        <input id="tlsInput" type="text" placeholder="Enter a domain (e.g., cloudflare.com or api.example.com)" required />
        <button id="tlsBtn" type="submit">Scan Domain</button>
      </form>
      <div class="examples">
        Try:
        <a onclick="quickTls('cloudflare.com')">cloudflare.com</a>
        <a onclick="quickTls('google.com')">google.com</a>
        <a onclick="quickTls('github.com')">github.com</a>
      </div>
      <div class="error-box" id="tlsError"></div>
      <div id="tlsOutput"></div>
    </section>

    <!-- Panel 2: Code & Repo -->
    <section class="panel" id="panel-repo">
      <div class="split-grid">
        <div class="card">
          <h3 style="margin:0 0 6px;font-size:16px;">Scan a Public GitHub Repo</h3>
          <p class="small-muted" style="margin:0 0 12px;">Downloads the public archive in-memory and scans code, configs, certs, and dependencies.</p>
          <form class="scan-form" id="githubForm">
            <input id="githubInput" type="url" placeholder="https://github.com/owner/repo" required />
            <button id="githubBtn" type="submit">Scan</button>
          </form>
        </div>
        <div class="card">
          <h3 style="margin:0 0 6px;font-size:16px;">Upload a Repository ZIP</h3>
          <p class="small-muted" style="margin:0 0 12px;">Zero-retention scan (max 15 MB) with Zip-Slip protection.</p>
          <form class="scan-form" id="zipForm">
            <input id="zipInput" type="file" accept=".zip" required style="font-size:13px;padding:8px;" />
            <button id="zipBtn" type="submit">Upload &amp; Scan</button>
          </form>
        </div>
      </div>
      <div class="error-box" id="repoError"></div>
      <div id="repoOutput"></div>
    </section>

    <!-- Panel 3: AWS KMS / ACM -->
    <section class="panel" id="panel-aws">
      <div class="card">
        <h3 style="margin:0 0 6px;font-size:16px;">Read-Only AWS KMS &amp; ACM Inventory</h3>
        <p class="small-muted" style="margin:0 0 12px;">
          Run <code>aws_pqc_scan.py</code> locally with a strictly read-only IAM policy (no private keys or plaintext data ever accessed).
        </p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
          <button type="button" class="btn-secondary" id="copyIamBtn">Copy Read-Only IAM Policy</button>
          <button type="button" class="btn-secondary" id="copyAwsCliBtn">Copy CLI Command</button>
        </div>
        <pre class="code-box" id="iamPolicyBox">Loading IAM policy...</pre>
      </div>
    </section>

    <!-- Panel 4: Unified CBOM -->
    <section class="panel" id="panel-cbom">
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
          <div>
            <h3 style="margin:0 0 4px;font-size:16px;">Session Unified CycloneDX v1.6 CBOM</h3>
            <p class="small-muted" id="cbomStatusText" style="margin:0;">Run a TLS or Repo scan to add cryptographic assets to your unified CBOM.</p>
          </div>
          <button type="button" class="btn-primary" id="downloadMergedBtn" disabled>Download Merged CBOM</button>
        </div>
      </div>
      <pre class="code-box" id="mergedCbomBox" style="display:none;"></pre>
    </section>
  </div>

  <script>
    const sessionCboms = [];

    const TIER_LABELS = { ready: 'PQ-Ready', upgrade: 'Upgrade Recommended', action: 'Action Required', fix_now: 'Fix Now', unknown: 'Unknown' };

    function tierLabel(t) { return TIER_LABELS[t] || 'Unknown'; }


    function escapeHtml(str) {
      return String(str ?? "").replace(/[&<>"']/g, s => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
      }[s]));
    }

    document.getElementById("mainNav").addEventListener("click", (e) => {
      const btn = e.target.closest(".nav-tab");
      if (!btn) return;
      document.querySelectorAll(".nav-tab").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById("panel-" + btn.dataset.tab).classList.add("active");
    });

    function addToSessionCbom(label, cbom) {
      sessionCboms.push({ label, cbom });
      document.getElementById("cbomCount").textContent = String(sessionCboms.length);
      refreshMergedCbom();
    }

    async function refreshMergedCbom() {
      if (sessionCboms.length === 0) return;
      const res = await fetch("/api/merge-cbom", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          app_name: "ciphermap-unified",
          cboms: sessionCboms.map(x => x.cbom)
        })
      });
      if (!res.ok) return;
      const merged = await res.json();
      window._latestMergedCbom = merged;
      document.getElementById("cbomStatusText").textContent =
        `Merged ${sessionCboms.length} scan(s) (${merged.components.length} cryptographic assets).`;
      document.getElementById("downloadMergedBtn").disabled = false;
      const box = document.getElementById("mergedCbomBox");
      box.textContent = JSON.stringify(merged, null, 2);
      box.style.display = "block";
    }

    document.getElementById("downloadMergedBtn").addEventListener("click", () => {
      if (!window._latestMergedCbom) return;
      const blob = new Blob([JSON.stringify(window._latestMergedCbom, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "unified-cyclonedx-cbom.json";
      a.click();
      URL.revokeObjectURL(url);
    });

    function quickTls(domain) {
      document.getElementById("tlsInput").value = domain;
      document.getElementById("tlsForm").requestSubmit();
    }

    function renderFindingsHtml(findings) {
      return (findings || []).map(f => `
        <div class="finding">
          <div class="finding-head">
            <span class="pill pill-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
            <span class="finding-title">${escapeHtml(f.title)}${f.file_path ? ` (${escapeHtml(f.file_path)}${f.line ? ':' + f.line : ''})` : ''}</span>
          </div>
          ${f.detail ? `<p class="finding-detail">${escapeHtml(f.detail)}</p>` : ''}
          <p class="finding-rec"><strong>Action:</strong> ${escapeHtml(f.recommendation)}</p>
        </div>
      `).join("");
    }

    document.getElementById("tlsForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const target = document.getElementById("tlsInput").value.trim();
      const btn = document.getElementById("tlsBtn");
      const errBox = document.getElementById("tlsError");
      const out = document.getElementById("tlsOutput");
      errBox.style.display = "none";
      out.innerHTML = "";
      btn.disabled = true;
      btn.textContent = "Scanning...";
      try {
        const res = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Scan failed.");
        const s = data.scan;
        addToSessionCbom(`${s.host}:${s.port}`, data.cbom);
        out.innerHTML = `
          <div class="summary-card">
            <div class="grade-wrap">
              <div class="tier-badge tier-${escapeHtml(s.tier)}">${escapeHtml(tierLabel(s.tier))}</div>
              <div>
                <p class="host-title">${escapeHtml(s.host)}:${escapeHtml(s.port)}</p>
                <p class="risk-label">${escapeHtml(s.risk_status)}</p>
              </div>
            </div>
          </div>
          <div class="metrics">
            <div class="metric"><div class="metric-label">TLS Protocol</div><div class="metric-val">${escapeHtml(s.tls_version || 'Unknown')}</div></div>
            <div class="metric"><div class="metric-label">Key Exchange</div><div class="metric-val">${escapeHtml(s.key_exchange_group || 'Classical')}</div></div>
            <div class="metric"><div class="metric-label">Certificate Key</div><div class="metric-val">${escapeHtml(s.cert_key_algorithm)} (${escapeHtml(s.cert_key_bits)}-bit)</div></div>
            <div class="metric"><div class="metric-label">Cert Expiry</div><div class="metric-val">${escapeHtml(s.cert_days_remaining)} days left</div></div>
          </div>
          ${renderFindingsHtml(s.findings)}
        `;
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = "block";
      } finally {
        btn.disabled = false;
        btn.textContent = "Scan Domain";
      }
    });

    function renderRepoResult(data) {
      const s = data.scan;
      addToSessionCbom(s.target_path, data.cbom);
      document.getElementById("repoOutput").innerHTML = `
        <div class="summary-card">
          <div class="grade-wrap">
            <div class="tier-badge tier-${escapeHtml(s.tier)}">${escapeHtml(tierLabel(s.tier))}</div>
            <div>
              <p class="host-title">${escapeHtml(s.target_path)}</p>
              <p class="risk-label">${escapeHtml(s.risk_status)} (${s.files_scanned} files scanned)</p>
            </div>
          </div>
        </div>
        ${renderFindingsHtml(s.findings)}
      `;
    }

    document.getElementById("githubForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const repo_url = document.getElementById("githubInput").value.trim();
      const btn = document.getElementById("githubBtn");
      const errBox = document.getElementById("repoError");
      errBox.style.display = "none";
      btn.disabled = true;
      btn.textContent = "Scanning...";
      try {
        const res = await fetch("/api/scan-repo/github", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ repo_url })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "GitHub scan failed.");
        renderRepoResult(data);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = "block";
      } finally {
        btn.disabled = false;
        btn.textContent = "Scan";
      }
    });

    document.getElementById("zipForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const file = document.getElementById("zipInput").files[0];
      if (!file) return;
      const btn = document.getElementById("zipBtn");
      const errBox = document.getElementById("repoError");
      errBox.style.display = "none";
      btn.disabled = true;
      btn.textContent = "Scanning...";
      try {
        const fd = new FormData();
        fd.append("file", file);
        const res = await fetch("/api/scan-repo/upload", { method: "POST", body: fd });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "ZIP scan failed.");
        renderRepoResult(data);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.style.display = "block";
      } finally {
        btn.disabled = false;
        btn.textContent = "Upload & Scan";
      }
    });

    fetch("/api/aws-policy").then(r => r.json()).then(p => {
      document.getElementById("iamPolicyBox").textContent = JSON.stringify(p, null, 2);
    }).catch(() => {});

    document.getElementById("copyIamBtn").addEventListener("click", () => {
      navigator.clipboard.writeText(document.getElementById("iamPolicyBox").textContent);
    });
    document.getElementById("copyAwsCliBtn").addEventListener("click", () => {
      navigator.clipboard.writeText("python3 aws_pqc_scan.py --region us-east-1 --cbom > aws-cbom.json");
    });
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def index() -> HTMLResponse:
    return HTMLResponse(content=UI_HTML)
