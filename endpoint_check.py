#!/usr/bin/env python3
"""
endpoint_check.py - The free, OPT-IN "public endpoint check" one-pager.

Send this ONLY to someone who has asked for it ("yes, send it").
Never attach it to a cold message.

    python endpoint_check.py company.com --name "Company Inc" --by "Your Name"
    -> endpoint_check_company.com.html   (open in Chrome -> Print -> Save as PDF)

It checks the apex domain and common product hosts (app., api., auth., login., ...),
runs the same passive TLS handshake a browser does, and explains each result in one line.
"""

from __future__ import annotations

import argparse
import datetime
import html
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pqc_scan
from surface_benchmark import discover


def _esc(x: object) -> str:
    return html.escape("" if x is None else str(x))


def explain(r: pqc_scan.ScanResult) -> tuple[str, str, str]:
    """(status css class, status text, one-line next step)."""
    if r.error:
        return "unk", "Not checked", "Could not complete a handshake from the public internet (may be private, firewalled or slow)."
    issuer = (r.cert_issuer or "").lower()
    aws = "amazon" in issuer
    if r.pqc_key_exchange:
        return "ok", "Post-quantum (hybrid)", "Nothing to do. Re-check after load balancer / CDN changes."
    if r.tls_version != "TLSv1.3":
        step = "Enable TLS 1.3 first (required for post-quantum key exchange)."
        if aws:
            step += " On an AWS ALB: set ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09, which does both."
        return "bad", f"{r.tls_version or 'TLS'} only", step
    if aws:
        return ("mid", "Classical (TLS 1.3)",
                "Likely an AWS load balancer or API endpoint on an older policy. For an ALB: switch the listener to "
                "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 (one setting, no client impact).")
    return ("mid", "Classical (TLS 1.3)",
            "Enable X25519MLKEM768 on this endpoint's TLS terminator (CDN, load balancer, NGINX with OpenSSL 3.5+, Envoy).")


def render(domain: str, name: str, by: str, results: list[tuple[str, pqc_scan.ScanResult]]) -> str:
    rows = []
    counts = {"ok": 0, "mid": 0, "bad": 0, "unk": 0}
    for host, r in results:
        cls, status, step = explain(r)
        counts[cls] += 1
        kex = r.key_exchange_group or "-"
        rows.append(
            f"<tr><td><strong>{_esc(host)}</strong></td><td>{_esc(r.tls_version or '-')}</td>"
            f"<td><code>{_esc(kex)}</code></td><td><span class='s s-{cls}'>{_esc(status)}</span></td>"
            f"<td>{_esc(step)}</td></tr>"
        )
    checked = len(results) - counts["unk"]
    today = datetime.date.today().strftime("%d %B %Y")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Public Endpoint Post-Quantum Check - {_esc(name)}</title>
<style>
 body{{font-family:-apple-system,"Segoe UI",Roboto,sans-serif;color:#0f172a;max-width:900px;margin:28px auto;padding:0 24px;font-size:13.5px;line-height:1.5}}
 h1{{font-size:22px;margin:0 0 4px}} .meta{{color:#475569;font-size:12.5px;margin:0 0 18px}}
 .kpis{{display:flex;gap:10px;margin:14px 0 18px}} .k{{flex:1;border:1px solid #e2e8f0;border-radius:10px;padding:10px 12px}}
 .k b{{display:block;font-size:20px}} table{{width:100%;border-collapse:collapse}} th,td{{text-align:left;padding:8px 9px;border-bottom:1px solid #e2e8f0;vertical-align:top}}
 th{{font-size:11px;text-transform:uppercase;color:#475569;background:#f8fafc}}
 .s{{font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;white-space:nowrap}}
 .s-ok{{background:#ecfdf5;color:#047857}} .s-mid{{background:#eff6ff;color:#1d4ed8}} .s-bad{{background:#fffbeb;color:#b45309}} .s-unk{{background:#f1f5f9;color:#475569}}
 .box{{background:#f8fafc;border-left:4px solid #0f172a;padding:10px 14px;margin:18px 0;border-radius:0 8px 8px 0}}
 .foot{{color:#64748b;font-size:11.5px;margin-top:20px;border-top:1px solid #e2e8f0;padding-top:10px}}
 @media print{{.noprint{{display:none}}}}
</style></head><body>
<p class="noprint" style="text-align:right"><button onclick="window.print()">Print / Save as PDF</button></p>
<h1>Public Endpoint Post-Quantum Check: {_esc(name)}</h1>
<p class="meta">{_esc(domain)} &bull; {today} &bull; Prepared at your request by {_esc(by)} &bull; Passive TLS handshakes from the public internet</p>

<div class="kpis">
 <div class="k"><b>{checked}</b>public hosts checked</div>
 <div class="k"><b style="color:#047857">{counts['ok']}</b>already post-quantum</div>
 <div class="k"><b style="color:#1d4ed8">{counts['mid']}</b>modern, classical key exchange</div>
 <div class="k"><b style="color:#b45309">{counts['bad']}</b>TLS 1.2 only</div>
</div>

<table><thead><tr><th>Host</th><th>TLS</th><th>Key exchange</th><th>Status</th><th>Next step</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>

<div class="box"><strong>Why this matters:</strong> traffic recorded today on a classical key exchange could be decrypted once a
large quantum computer exists ("harvest now, decrypt later"). Hybrid <code>X25519MLKEM768</code> (classical + ML-KEM, FIPS 203)
removes that risk for new connections and keeps classical security. Browsers and CDNs already support it, so it is usually a
configuration change on the endpoint that terminates TLS.</div>

<div class="box"><strong>What this check does not cover:</strong> anything not publicly reachable (internal services, mTLS partner links,
SFTP/PGP file transfers, VPN), source code, keys and certificates in use, and the documented cipher-suite inventory and
response strategy PCI DSS v4.0.1 requirement 12.3.3 asks for. Those are part of the full assessment.</div>

<p class="foot">Method: for each hostname that resolves publicly (apex plus common product subdomains, excluding wildcard DNS),
one TLS 1.3 ClientHello offering X25519MLKEM768 and one standard handshake were made, the same as a browser opening the page.
Results are a point-in-time view from one location; CDNs can vary by region. This is a technical check, not an audit opinion.
Generated with Ciphermap (open source).</p>
</body></html>"""


def main() -> int:
    ap = argparse.ArgumentParser(description="Opt-in public endpoint post-quantum check (one page).")
    ap.add_argument("domain")
    ap.add_argument("--name", help="Company name for the title (default: the domain)")
    ap.add_argument("--by", default="Ciphermap", help="Your name")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--timeout", type=float, default=6.0)
    args = ap.parse_args()

    domain = args.domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    hosts = [h for _, h in discover(domain)]
    if not hosts:
        print(f"No public hosts resolved for {domain}.")
        return 1
    print(f"Checking {len(hosts)} hosts: {', '.join(hosts)}")
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(zip(hosts, pool.map(lambda h: pqc_scan.scan_host(h, 443, args.timeout), hosts)))
    out = args.out or Path(f"endpoint_check_{domain}.html")
    out.write_text(render(domain, args.name or domain, args.by, results), encoding="utf-8")
    for h, r in results:
        print(f"  {h:<32} {explain(r)[1]}")
    print(f"\nSaved: {out}  (open in Chrome -> Print -> Save as PDF)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
