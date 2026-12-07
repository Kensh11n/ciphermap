#!/usr/bin/env python3
"""
generate_audit_report.py - Client-Ready Crypto-Agility Assessment Report Generator
Combines JSON outputs from pqc_scan.py, repo_cbom_scan.py, and aws_pqc_scan.py
(plus optional third-party CycloneDX CBOMs) with verified remediation configs into a
print-to-PDF HTML assessment report with SOC 2 / PCI-DSS mapping, NIST IR 8547 timelines,
hybrid key exchange (FIPS 203), ML-DSA (FIPS 204) and hash-based SLH-DSA (FIPS 205) guidance.

Important wording rule: this report is an independent TECHNICAL ASSESSMENT that produces
evidence-ready inventory. It is NOT an attestation and must never be described as
"audit evidence you hand directly to auditors". Auditors decide what they accept.

Usage:
    python3 generate_audit_report.py --client "Acme Fintech" --tls tls.json --repo repo.json --out report.html
    python3 generate_audit_report.py --demo --out sample_audit_report.html
"""

from __future__ import annotations

import argparse
import datetime
import html
import json
import sys
from pathlib import Path
from typing import Any, Optional

import pqc_remediate
import pqc_tiers

# Backward compatibility: older JSON outputs used letter grades.
_LEGACY_GRADE_TO_TIER = {"A": "ready", "B": "upgrade", "C": "upgrade", "D": "action", "F": "fix_now"}


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def _layer_tier(data: Optional[dict[str, Any]]) -> Optional[str]:
    if not data:
        return None
    tier = data.get("tier")
    if tier in pqc_tiers.TIERS:
        return tier
    return _LEGACY_GRADE_TO_TIER.get(str(data.get("grade", "")).upper(), "unknown")


def _compute_overall_tier(
    tls_data: Optional[dict[str, Any]],
    repo_data: Optional[dict[str, Any]],
    aws_data: Optional[dict[str, Any]],
) -> tuple[str, dict[str, int]]:
    counts = {"critical": 0, "warning": 0, "info": 0, "pass": 0}

    for src, key in ((tls_data, "findings"), (repo_data, "findings"), (aws_data, "assets")):
        if not src:
            continue
        for item in src.get(key, []):
            sev = str(item.get("severity", "info")).lower()
            counts[sev] = counts.get(sev, 0) + 1

    tiers = [t for t in (_layer_tier(tls_data), _layer_tier(repo_data), _layer_tier(aws_data)) if t]
    return pqc_tiers.worst(*tiers), counts


def _build_demo_inputs() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Fictional sample client. Every value here is invented for demonstration."""
    tls = {
        "host": "api.acme-fintech.example",
        "port": 443,
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "key_exchange_group": "x25519",
        "pqc_key_exchange": False,
        "pqc_probe_ok": True,
        "cert_key_algorithm": "RSA",
        "cert_key_bits": 2048,
        "cert_sig_hash": "SHA256",
        "cert_days_remaining": 64,
        "tier": "upgrade",
        "risk_status": "Modern classical TLS 1.3; hybrid PQC not yet enabled",
        "findings": [
            {
                "severity": "pass",
                "title": "TLS 1.3 supported",
                "detail": "Modern transport protocol required for post-quantum hybrid key exchange.",
                "recommendation": "Keep TLS 1.3 prioritized.",
            },
            {
                "severity": "info",
                "title": "Classical key exchange (no hybrid post-quantum yet)",
                "detail": "Server chose x25519 even though X25519MLKEM768 was offered. This is still the norm on most of the internet.",
                "recommendation": "Switch the ALB listener to ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 (one setting, no client impact).",
            },
            {
                "severity": "info",
                "title": "Classical certificate key (RSA, 2048-bit)",
                "detail": "Safe against classical computers today; NIST IR 8547 deprecates RSA-2048 after 2030 and disallows it after 2035.",
                "recommendation": "No action today: public CAs and browsers do not yet issue/accept ML-DSA web certificates. Keep issuance automated.",
            },
        ],
    }
    repo = {
        "target_path": "acme-fintech/payments-core",
        "files_scanned": 54,
        "tier": "fix_now",
        "risk_status": "Broken crypto in a security-relevant position",
        "crypto_libraries": [
            {"name": "cryptography", "ecosystem": "Python", "file_path": "requirements.txt"},
            {"name": "pyjwt", "ecosystem": "Python", "file_path": "requirements.txt"},
        ],
        "findings": [
            {
                "severity": "critical",
                "title": "Weak RSA key size (1024-bit) generated via rsa.generate_private_key",
                "file_path": "services/legacy_partner.py",
                "line": 42,
                "recommendation": "Rotate to RSA-3072 or ECDSA P-256 and move key generation behind KMS so the algorithm becomes a config change.",
            },
            {
                "severity": "critical",
                "title": "MD5 via hashlib.md5 (in a security-relevant context)",
                "file_path": "services/webhooks.py",
                "line": 27,
                "detail": "Called inside verify_partner_signature()",
                "recommendation": "Replace with HMAC-SHA-256 and coordinate the change with the partner.",
            },
            {
                "severity": "info",
                "title": "MD5 via hashlib.md5 (apparently a checksum / cache key)",
                "file_path": "services/cache.py",
                "line": 14,
                "detail": "Assigned to cache_key",
                "recommendation": "Likely non-security MD5 use. Add usedforsecurity=False to make that explicit.",
            },
            {
                "severity": "warning",
                "title": "Quantum-vulnerable asymmetric JWT algorithm (RS256) in jwt.encode",
                "file_path": "services/auth.py",
                "line": 88,
                "recommendation": "Normal today. Keep the signing key in KMS and the algorithm in config so it can be swapped later.",
            },
        ],
    }
    aws = {
        "region": "ap-south-1",
        "kms_keys_scanned": 2,
        "acm_certs_scanned": 1,
        "tier": "upgrade",
        "risk_status": "Classical RSA/ECC keys and certificates active (normal today); tracked for PQC migration",
        "assets": [
            {
                "severity": "info",
                "service": "kms",
                "resource_id": "arn:aws:kms:ap-south-1:123456789012:key/k-db-aes",
                "title": "KMS key (AES-256, Enabled): symmetric 256-bit encryption remains quantum-resistant.",
                "recommendation": "Keep automatic rotation enabled.",
            },
            {
                "severity": "warning",
                "service": "kms",
                "resource_id": "arn:aws:kms:ap-south-1:123456789012:key/k-jwt-rsa",
                "title": "KMS key (RSA-2048, Enabled): classical signing key used for JWTs.",
                "recommendation": "Track in CBOM. AWS KMS already offers ML-DSA keys; pilot one for an internal signing use case.",
            },
            {
                "severity": "warning",
                "service": "acm",
                "resource_id": "arn:aws:acm:ap-south-1:123456789012:certificate/c-prod-api",
                "title": "ACM certificate for api.acme-fintech.example uses classical RSA_2048 (attached to ALB).",
                "recommendation": "No certificate change possible yet. Confirm the ALB listener uses ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09.",
            },
        ],
    }
    return tls, repo, aws


def _render_findings_rows(items: list[dict[str, Any]], layer_label: str) -> str:
    if not items:
        return f"<p class='muted'>No findings recorded for {_esc(layer_label)}.</p>"
    rows: list[str] = []
    order = {"critical": 0, "warning": 1, "info": 2, "pass": 3}
    items = sorted(items, key=lambda i: order.get(str(i.get("severity", "info")).lower(), 2))
    for item in items:
        sev = str(item.get("severity", "info")).lower()
        title = item.get("title", "Untitled finding")
        loc_parts = []
        if item.get("file_path"):
            fp = str(item["file_path"]).replace("\\", "/")
            loc_parts.append(f"{fp}:{item['line']}" if item.get("line") else fp)
        if item.get("resource_id"):
            loc_parts.append(str(item["resource_id"]))
        if item.get("detail"):
            loc_parts.append(str(item["detail"]))
        evidence = " — ".join(loc_parts)
        evidence_html = f'<div class="evidence">{_esc(evidence)}</div>' if evidence else ""
        rec = item.get("recommendation", "")
        rows.append(
            f"<tr>"
            f"<td><span class='pill pill-{_esc(sev)}'>{_esc(sev.upper())}</span></td>"
            f"<td><strong>{_esc(title)}</strong>{evidence_html}</td>"
            f"<td>{_esc(rec)}</td>"
            f"</tr>"
        )
    return (
        "<table class='findings-table'>"
        "<thead><tr><th style='width:95px;'>Severity</th><th>Finding &amp; Evidence</th><th style='width:34%;'>Recommended Action</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def render_audit_report_html(
    client_name: str,
    tls_data: Optional[dict[str, Any]] = None,
    repo_data: Optional[dict[str, Any]] = None,
    aws_data: Optional[dict[str, Any]] = None,
    platform: str = "all",
    strict_tls13: bool = False,
    auditor_name: str = "Ciphermap Assessment",
    is_sample: bool = False,
) -> str:
    overall_tier, counts = _compute_overall_tier(tls_data, repo_data, aws_data)
    overall_label = pqc_tiers.label(overall_tier)
    overall_meaning = pqc_tiers.meaning(overall_tier)
    report_date = datetime.date.today().strftime("%B %d, %Y")
    target_domain = (tls_data or {}).get("host") or "api.example.com"
    remediations = pqc_remediate.generate_remediations(target_domain, platform=platform, strict_tls13=strict_tls13)

    scope_rows = []
    if tls_data:
        scope_rows.append(
            f"<tr><td>External TLS</td><td>{_esc(tls_data.get('host'))}:{_esc(tls_data.get('port', 443))}</td>"
            f"<td><span class='tier tier-{_esc(_layer_tier(tls_data))}'>{_esc(pqc_tiers.label(_layer_tier(tls_data) or 'unknown'))}</span> {_esc(tls_data.get('risk_status', ''))}</td></tr>"
        )
    if repo_data:
        scope_rows.append(
            f"<tr><td>Source Code &amp; Configs (AST + PEM)</td><td>{_esc(repo_data.get('target_path'))} ({_esc(repo_data.get('files_scanned', 0))} files)</td>"
            f"<td><span class='tier tier-{_esc(_layer_tier(repo_data))}'>{_esc(pqc_tiers.label(_layer_tier(repo_data) or 'unknown'))}</span> {_esc(repo_data.get('risk_status', ''))}</td></tr>"
        )
    if aws_data:
        scope_rows.append(
            f"<tr><td>AWS Cloud Metadata (Read-Only)</td><td>Region {_esc(aws_data.get('region'))} ({_esc(aws_data.get('kms_keys_scanned', 0))} KMS, {_esc(aws_data.get('acm_certs_scanned', 0))} ACM)</td>"
            f"<td><span class='tier tier-{_esc(_layer_tier(aws_data))}'>{_esc(pqc_tiers.label(_layer_tier(aws_data) or 'unknown'))}</span> {_esc(aws_data.get('risk_status', ''))}</td></tr>"
        )

    sections_html = []
    if tls_data:
        sections_html.append(
            f"<section class='section'><h2>2A. External TLS &amp; Certificate Assessment ({_esc(tls_data.get('host'))})</h2>"
            f"{_render_findings_rows(tls_data.get('findings', []), 'External TLS')}</section>"
        )
    if repo_data:
        sections_html.append(
            f"<section class='section'><h2>2B. Source Code, Config &amp; Certificate Assessment ({_esc(repo_data.get('target_path'))})</h2>"
            f"{_render_findings_rows(repo_data.get('findings', []), 'Repository')}</section>"
        )
    if aws_data:
        sections_html.append(
            f"<section class='section'><h2>2C. Read-Only AWS KMS &amp; ACM Assessment ({_esc(aws_data.get('region'))})</h2>"
            f"{_render_findings_rows(aws_data.get('assets', []), 'AWS')}</section>"
        )

    edge_already_pq = bool(tls_data and tls_data.get("pqc_key_exchange") and tls_data.get("tls_version") == "TLSv1.3")
    if edge_already_pq:
        remediation_blocks = (
            "<div class='rem-card'><h3>No edge change needed</h3>"
            f"<p class='verify-line'>{_esc(target_domain)} already negotiates hybrid <code>X25519MLKEM768</code> over TLS 1.3. "
            "Keep it that way: re-run <code>python pqc_scan.py "
            f"{_esc(target_domain)}</code> after any load balancer, CDN or proxy change, or add it to CI.</p></div>"
        )
    else:
        remediation_blocks = "".join(
            f"<div class='rem-card'>"
            f"<h3>{_esc(r['title'])}</h3>"
            f"<pre class='code-box'>{_esc(r['snippet'].rstrip())}</pre>"
            f"<p class='verify-line'><strong>Verify after deploy:</strong> <code>{_esc(r['verify_command'])}</code></p>"
            f"</div>"
            for r in remediations
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Crypto-Agility &amp; Post-Quantum Assessment — {_esc(client_name)}</title>
  <style>
    :root {{
      --ink: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
      --bg: #f8fafc;
      --surface: #ffffff;
      --pass: #047857; --pass-bg: #ecfdf5;
      --warn: #b45309; --warn-bg: #fffbeb;
      --crit: #b91c1c; --crit-bg: #fef2f2;
      --info: #1d4ed8; --info-bg: #eff6ff;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      color: var(--ink);
      background: var(--bg);
      line-height: 1.5;
      font-size: 14px;
    }}
    .page {{
      max-width: 960px;
      margin: 24px auto 64px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 40px 44px;
      box-shadow: 0 2px 10px rgba(15, 23, 42, 0.04);
    }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 20px;
      flex-wrap: wrap;
      border-bottom: 2px solid var(--ink);
      padding-bottom: 20px;
      margin-bottom: 26px;
    }}
    .eyebrow {{
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      color: var(--muted);
      margin-bottom: 6px;
    }}
    h1 {{ font-size: 26px; margin: 0 0 6px; letter-spacing: -0.02em; }}
    .meta {{ font-size: 13px; color: var(--muted); margin: 0; }}
    .status-box {{
      max-width: 260px;
      padding: 12px 16px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: #f8fafc;
    }}
    .status-label {{ font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
    .status-value {{ font-size: 16px; font-weight: 700; margin-top: 2px; }}
    .status-meaning {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
    .tier {{ display: inline-block; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; margin-right: 6px; }}
    .tier-ready {{ background: var(--pass-bg); color: var(--pass); }}
    .tier-upgrade {{ background: var(--info-bg); color: var(--info); }}
    .tier-action {{ background: var(--warn-bg); color: var(--warn); }}
    .tier-fix_now {{ background: var(--crit-bg); color: var(--crit); }}
    .tier-unknown {{ background: #f1f5f9; color: var(--muted); }}
    .sample-banner {{
      background: #fffbeb; border: 1px dashed #f59e0b; color: #92400e;
      padding: 8px 12px; border-radius: 8px; font-size: 12.5px; margin-bottom: 18px;
    }}
    .disclaimer {{ font-size: 12px; color: var(--muted); margin-top: 10px; }}
    .callout {{
      background: #f8fafc;
      border-left: 4px solid var(--ink);
      padding: 14px 18px;
      border-radius: 0 8px 8px 0;
      margin-bottom: 24px;
      font-size: 13.5px;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 12px;
      margin-bottom: 24px;
    }}
    .kpi {{
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
      background: #fcfcfd;
    }}
    .kpi-label {{ font-size: 11px; font-weight: 600; text-transform: uppercase; color: var(--muted); }}
    .kpi-val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
    .section {{ margin-top: 28px; }}
    h2 {{
      font-size: 16px;
      font-weight: 700;
      margin: 0 0 12px;
      padding-bottom: 6px;
      border-bottom: 1px solid var(--border);
    }}
    h3 {{ font-size: 14px; font-weight: 700; margin: 0 0 8px; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ background: #f8fafc; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
    .evidence {{ font-size: 12px; color: var(--muted); margin-top: 4px; word-break: break-word; }}
    .pill {{ display: inline-block; font-size: 10px; font-weight: 700; padding: 2px 8px; border-radius: 999px; }}
    .pill-critical {{ background: var(--crit-bg); color: var(--crit); }}
    .pill-warning {{ background: var(--warn-bg); color: var(--warn); }}
    .pill-info {{ background: var(--info-bg); color: var(--info); }}
    .pill-pass {{ background: var(--pass-bg); color: var(--pass); }}
    .rem-card {{
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      margin-bottom: 14px;
      page-break-inside: avoid;
    }}
    pre.code-box {{
      background: #0f172a;
      color: #e2e8f0;
      padding: 12px 14px;
      border-radius: 8px;
      font-size: 11.5px;
      line-height: 1.5;
      overflow-x: auto;
      margin: 0 0 8px;
    }}
    .verify-line {{ font-size: 12px; color: var(--muted); margin: 0; }}
    .grid-3 {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 14px;
    }}
    .info-card {{
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      background: #fcfcfd;
      page-break-inside: avoid;
    }}
    .info-card ul {{ margin: 8px 0 0; padding-left: 18px; font-size: 13px; }}
    .info-card li {{ margin-bottom: 6px; }}
    .footer {{
      margin-top: 32px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
    }}
    .print-bar {{
      max-width: 960px;
      margin: 18px auto 0;
      display: flex;
      justify-content: flex-end;
    }}
    .print-btn {{
      background: var(--ink);
      color: #fff;
      border: none;
      border-radius: 8px;
      padding: 9px 16px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }}
    @media print {{
      body {{ background: #fff; }}
      .print-bar {{ display: none; }}
      .page {{ margin: 0; border: none; box-shadow: none; padding: 0; max-width: 100%; }}
    }}
  </style>
</head>
<body>
  <div class="print-bar">
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
  </div>

  <main class="page">
    <header class="header">
      <div>
        <div class="eyebrow">Crypto-Agility &amp; Post-Quantum Readiness Assessment</div>
        <h1>{_esc(client_name)}</h1>
        <p class="meta">Prepared by {_esc(auditor_name)} &bull; {report_date} &bull; OWASP CycloneDX v1.6 CBOM &bull; NIST IR 8547 / FIPS 203, 204, 205</p>
      </div>
      <div class="status-box">
        <div class="status-label">Highest-priority status</div>
        <div class="status-value"><span class="tier tier-{_esc(overall_tier)}">{_esc(overall_label)}</span></div>
        <div class="status-meaning">{_esc(overall_meaning)}</div>
      </div>
    </header>
    {'<div class="sample-banner"><strong>Sample report.</strong> Acme Fintech is a fictional company; all findings are invented to show the format.</div>' if is_sample else ''}

    <div class="callout">
      <strong>Why crypto-agility, not a one-time algorithm swap:</strong>
      On 2 Dec 2026 the NSA, CISA and ONCD urged organizations to accelerate post-quantum migration, starting with a cryptographic
      inventory. The same week, AI-assisted research on structured lattice problems was disclosed; the UK NCSC assessed that it does not
      threaten deployed <strong>ML-KEM</strong> or <strong>ML-DSA</strong>. The practical lesson is to avoid betting everything on one
      algorithm family: know where your cryptography lives (CBOM), use <strong>hybrid</strong> key exchange (classical + ML-KEM) at the edge,
      and make algorithms a configuration choice so that a hash-based option such as <strong>SLH-DSA (FIPS 205)</strong> can be adopted
      for long-lived signatures if needed.
    </div>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Fix Now</div><div class="kpi-val" style="color:var(--crit);">{counts['critical']}</div></div>
      <div class="kpi"><div class="kpi-label">Review / Plan</div><div class="kpi-val" style="color:var(--warn);">{counts['warning']}</div></div>
      <div class="kpi"><div class="kpi-label">Informational</div><div class="kpi-val" style="color:var(--info);">{counts['info']}</div></div>
      <div class="kpi"><div class="kpi-label">Already Modern</div><div class="kpi-val" style="color:var(--pass);">{counts['pass']}</div></div>
    </div>

    <section class="section">
      <h2>1. Scope &amp; How This Supports Your Compliance Work</h2>
      <table>
        <thead><tr><th>Assessed Layer</th><th>Target Scope</th><th>Layer Status</th></tr></thead>
        <tbody>{''.join(scope_rows)}</tbody>
      </table>
      <table style="margin-top:16px;">
        <thead><tr><th>Framework</th><th>Related Control Area</th><th>Supporting Documentation in This Report</th></tr></thead>
        <tbody>
          <tr>
            <td><strong>SOC 2 Type II</strong></td>
            <td>CC6.1 / CC6.7 (Logical Access &amp; Transmission Security)</td>
            <td>Point-in-time record of TLS protocol/cipher posture, weak-crypto findings with remediation status, and a CI/CD regression gate.</td>
          </tr>
          <tr>
            <td><strong>PCI-DSS v4.0.1</strong></td>
            <td>Req. 4.2.1 &amp; 12.3.3 (Strong Cryptography &amp; Cipher Inventory)</td>
            <td>OWASP CycloneDX v1.6 CBOM listing protocols, cipher suites, certificates and cloud keys in scope, as input to the 12.3.3 annual review.</td>
          </tr>
          <tr>
            <td><strong>Enterprise Security Questionnaires</strong></td>
            <td>Post-Quantum Roadmap &amp; Crypto-Agility</td>
            <td>Hybrid TLS verification, a written crypto-agility approach, and a prioritized 30/60/90-day plan you can quote in answers.</td>
          </tr>
        </tbody>
      </table>
      <p class="disclaimer">This is an independent technical assessment, not an audit opinion or attestation. It is designed as supporting
      documentation; your auditor or QSA decides what evidence they accept.</p>
    </section>

    {''.join(sections_html)}

    <section class="section">
      <h2>3. Crypto-Agility Architecture &amp; Hard-Layer Coverage Checklist</h2>
      <div class="grid-3">
        <div class="info-card">
          <h3>Hybrid Key Exchange First</h3>
          <ul>
            <li>Combine classical ECDHE with ML-KEM (<code>X25519MLKEM768</code>) on all TLS 1.3 edges.</li>
            <li>Protects against Harvest Now, Decrypt Later while preserving classical security if lattice math advances.</li>
          </ul>
        </div>
        <div class="info-card">
          <h3>Signatures: Agility Before Migration</h3>
          <ul>
            <li>Public web certificates cannot move to ML-DSA yet (CAs/browsers do not issue or accept them). Nothing to do there except keep renewal automated.</li>
            <li>Where you control both ends (internal PKI, code/firmware signing, service-to-service tokens), keep algorithms in config and evaluate ML-DSA, with hash-based <strong>SLH-DSA</strong> as a non-lattice option for long-lived signatures.</li>
          </ul>
        </div>
        <div class="info-card">
          <h3>Hard-Layer Follow-Up Scope</h3>
          <ul>
            <li><strong>Not covered by this assessment:</strong> internal mTLS, SSH, HSMs, databases, vendor/partner integrations, and non-Python code beyond pattern matching. These usually hold the hardest-to-migrate cryptography.</li>
            <li>Decouple key algorithms from application code via KMS/vault abstraction.</li>
          </ul>
        </div>
      </div>
    </section>

    <section class="section">
      <h2>4. Edge Remediation Reference Configurations ({_esc(target_domain)})</h2>
      <p class="meta" style="margin-bottom:14px;">Reference snippets to enable hybrid <code>X25519MLKEM768</code> and disable weak TLS protocols. Checked against vendor
      documentation as of December 2026; apply in staging first and use only the block matching your stack.</p>
      {remediation_blocks}
    </section>

    <section class="section">
      <h2>5. Recommended 30 / 60 / 90-Day Crypto-Agility Roadmap</h2>
      <div class="grid-3">
        <div class="info-card">
          <h3>Days 1–30: Hygiene &amp; Guardrails</h3>
          <ul>
            <li>Close every <strong>Fix Now</strong> item (RSA &lt; 2048-bit, weak hashes in security code, static RSA, expired certs, committed keys).</li>
            <li>Triage each MD5/SHA-1 <em>review</em> item: replace it, or mark it <code>usedforsecurity=False</code> and document why.</li>
            <li>Add <code>.github/workflows/pqc-gate.yml</code> to prevent weak crypto regressions in pull requests.</li>
          </ul>
        </div>
        <div class="info-card">
          <h3>Days 31–60: Hybrid Edge &amp; Deep CBOM</h3>
          <ul>
            <li>Enable hybrid <code>X25519MLKEM768</code> on every public edge (usually one policy change on ALB; already on by default on CloudFront and Cloudflare).</li>
            <li>Expand CBOM coverage to internal JVM/Go services, mTLS, SSH, and critical SaaS/fintech vendors.</li>
          </ul>
        </div>
        <div class="info-card">
          <h3>Days 61–90: Agility &amp; Audit Readiness</h3>
          <ul>
            <li>Store the CycloneDX CBOM with your SOC 2 / PCI documentation and regenerate it in CI on each release.</li>
            <li>Prove agility once: rotate one internal signing key end-to-end through KMS/vault, and pilot an ML-DSA key in AWS KMS for an internal use case.</li>
          </ul>
        </div>
      </div>
    </section>

    <footer class="footer">
      <span>Generated with Ciphermap (read-only cryptographic inventory)</span>
      <span>Confidential — prepared for {_esc(client_name)}</span>
    </footer>
  </main>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a client-ready HTML/PDF Crypto-Agility & PQC assessment report.")
    parser.add_argument("--client", default="Acme Fintech", help="Client organization name")
    parser.add_argument("--auditor", default="Ciphermap Assessment", help="Your name / consultancy name shown on the report")
    parser.add_argument("--tls", type=Path, default=None, help="Path to pqc_scan.py --json output")
    parser.add_argument("--repo", type=Path, default=None, help="Path to repo_cbom_scan.py --json output")
    parser.add_argument("--aws", type=Path, default=None, help="Path to aws_pqc_scan.py --json output")
    parser.add_argument("--bundle", type=Path, default=None,
                        help="Folder produced by collect_evidence.py (reads tls.json, repo.json, aws.json if present)")
    parser.add_argument(
        "--platform",
        default="all",
        choices=["all", "nginx", "aws_alb", "aws_cloudfront", "cloudflare"],
        help="Remediation config platform(s) to include",
    )
    parser.add_argument("--strict-tls13", action="store_true", help="Generate TLS 1.3-only remediation configs")
    parser.add_argument("--demo", action="store_true", help="Generate a realistic sample client audit report")
    parser.add_argument("--out", type=Path, default=Path("pqc_audit_report.html"), help="Output HTML report path")
    args = parser.parse_args()

    if args.demo:
        tls_data, repo_data, aws_data = _build_demo_inputs()
    else:
        if args.bundle:
            for name in ("tls", "repo", "aws"):
                candidate = args.bundle / f"{name}.json"
                if getattr(args, name) is None and candidate.exists():
                    setattr(args, name, candidate)
        tls_data = json.loads(args.tls.read_text(encoding="utf-8")) if args.tls else None
        repo_data = json.loads(args.repo.read_text(encoding="utf-8")) if args.repo else None
        aws_data = json.loads(args.aws.read_text(encoding="utf-8")) if args.aws else None
        if not any((tls_data, repo_data, aws_data)):
            parser.error("Provide at least one of --bundle, --tls, --repo, --aws, or use --demo.")
        if tls_data and tls_data.get("error"):
            tls_data = None  # don't render a failed scan as a finding set

    html_doc = render_audit_report_html(
        client_name=args.client,
        tls_data=tls_data,
        repo_data=repo_data,
        aws_data=aws_data,
        platform=args.platform,
        strict_tls13=args.strict_tls13,
        auditor_name=args.auditor,
        is_sample=args.demo,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(html_doc, encoding="utf-8")
    print(f"Generated crypto-agility assessment report: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
