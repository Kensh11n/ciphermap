#!/usr/bin/env python3
"""
surface_benchmark.py - Does the PRODUCT edge lag the MARKETING edge?

The first benchmark scanned apex domains (example.com). Those are usually marketing
sites on Cloudflare/Webflow/Vercel, which enable hybrid PQC by default. The product
itself (app., api., auth., login. ...) often runs on different infrastructure such as
AWS ALBs created by Terraform defaults, self-hosted NGINX/Envoy, or an identity provider.

For every company domain this script:
  1. resolves a fixed list of common product subdomains (DNS only),
  2. detects wildcard DNS (so marketing-site catch-alls are not double counted),
  3. runs the same passive TLS handshake as pqc_scan.py on each live, distinct host,
  4. reports PQC adoption per subdomain type, plus how many companies have a
     PQ-ready apex but at least one product host that is NOT PQ-ready.

Usage:
    python surface_benchmark.py --domains domains.txt --out surface.csv --summary-json surface_summary.json

Etiquette: passive handshakes only (the same thing a browser does), 8 workers by
default, results are for your own analysis. Publish aggregate numbers only.
"""

from __future__ import annotations

import argparse
import csv
import json
import secrets
import socket
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pqc_scan
import pqc_tiers
from benchmark_tls import load_domains

LABELS = ["@", "www", "app", "api", "auth", "login", "portal", "dashboard", "my", "secure", "id", "sso"]
PRODUCT_LABELS = [l for l in LABELS if l not in ("@", "www")]


def _resolve(host: str) -> frozenset[str]:
    try:
        return frozenset(i[4][0] for i in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM))
    except (socket.gaierror, UnicodeError, OSError):
        return frozenset()


def discover(domain: str) -> list[tuple[str, str]]:
    """Return [(label, host)] for live hosts, skipping wildcard catch-alls."""
    wildcard_ips = _resolve(f"ciphermap-{secrets.token_hex(4)}.{domain}")
    hosts: list[tuple[str, str]] = []
    for label in LABELS:
        host = domain if label == "@" else f"{label}.{domain}"
        ips = _resolve(host)
        if not ips:
            continue
        if label not in ("@", "www") and wildcard_ips and ips == wildcard_ips:
            continue  # wildcard DNS catch-all, not a real product host
        hosts.append((label, host))
    return hosts


def main() -> int:
    ap = argparse.ArgumentParser(description="Compare PQC adoption on marketing vs product hosts.")
    ap.add_argument("--domains", type=Path, default=Path("domains.txt"))
    ap.add_argument("--out", type=Path, default=Path("surface.csv"))
    ap.add_argument("--summary-json", type=Path, default=None)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--limit", type=int, default=0, help="Only the first N domains (for a quick trial)")
    args = ap.parse_args()

    domains = [d for d, _ in load_domains(args.domains)]
    if args.limit:
        domains = domains[: args.limit]

    print(f"[1/2] Discovering product hosts for {len(domains)} domains (DNS only)...")
    targets: list[tuple[str, str, str]] = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(discover, d): d for d in domains}
        for f in as_completed(futs):
            d = futs[f]
            for label, host in f.result():
                targets.append((d, label, host))
    print(f"      {len(targets)} live hosts found")

    print(f"[2/2] Passive TLS handshakes on {len(targets)} hosts...")
    rows = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(pqc_scan.scan_host, h, 443, args.timeout): (d, l, h) for d, l, h in targets}
        for i, f in enumerate(as_completed(futs), 1):
            d, l, h = futs[f]
            r = f.result()
            rows.append({
                "domain": d, "label": l, "host": h,
                "tier": pqc_tiers.label(r.tier),
                "tls_version": r.tls_version or "",
                "key_exchange_group": r.key_exchange_group or "",
                "pqc": r.pqc_key_exchange,
                "probe_ok": r.pqc_probe_ok,
                "cert": f"{r.cert_key_algorithm or ''} {r.cert_key_bits or ''}".strip(),
                "issuer_hint": (r.cert_issuer or "")[:60] if hasattr(r, "cert_issuer") else "",
                "error": (r.error or "")[:120],
            })
            if i % 25 == 0:
                print(f"      {i}/{len(targets)}")

    rows.sort(key=lambda x: (x["domain"], LABELS.index(x["label"])))
    with args.out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else ["domain"])
        w.writeheader()
        w.writerows(rows)

    # ---- per-label stats
    by_label: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        if not r["error"]:
            by_label[r["label"]].append(r)
    label_stats = {}
    for label in LABELS:
        rs = by_label.get(label, [])
        if not rs:
            continue
        pq = sum(1 for r in rs if r["pqc"])
        t13 = sum(1 for r in rs if r["tls_version"] == "TLSv1.3")
        label_stats[label] = {"hosts": len(rs), "pq_ready": pq, "pq_pct": round(100 * pq / len(rs), 1),
                              "tls13_pct": round(100 * t13 / len(rs), 1)}

    # ---- the key hypothesis: apex PQ-ready but a product host is not
    per_domain: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        if not r["error"]:
            per_domain[r["domain"]].append(r)
    gap_domains = []
    with_product = 0
    for d, rs in per_domain.items():
        apex = next((r for r in rs if r["label"] == "@"), None)
        product = [r for r in rs if r["label"] in PRODUCT_LABELS]
        if product:
            with_product += 1
        if apex and apex["pqc"] and any(not r["pqc"] for r in product):
            gap_domains.append(d)

    all_ok = [r for r in rows if not r["error"]]
    summary = {
        "domains": len(domains),
        "live_hosts": len(rows),
        "scanned_ok": len(all_ok),
        "errors": len(rows) - len(all_ok),
        "overall_pq_pct": round(100 * sum(1 for r in all_ok if r["pqc"]) / len(all_ok), 1) if all_ok else 0,
        "per_label": label_stats,
        "domains_with_product_hosts": with_product,
        "apex_pq_but_product_host_not": len(gap_domains),
        "apex_pq_but_product_host_not_pct_of_domains_with_product_hosts":
            round(100 * len(gap_domains) / with_product, 1) if with_product else 0,
    }

    print("\n=== Marketing edge vs product edge ===")
    print(f"Domains: {summary['domains']}   live hosts: {summary['live_hosts']}   scanned OK: {summary['scanned_ok']}   errors: {summary['errors']}")
    print(f"Overall hybrid-PQ: {summary['overall_pq_pct']}%\n")
    print(f"{'label':<10}{'hosts':>7}{'PQ-ready':>10}{'PQ %':>8}{'TLS1.3 %':>10}")
    for label, st in label_stats.items():
        print(f"{label:<10}{st['hosts']:>7}{st['pq_ready']:>10}{st['pq_pct']:>8}{st['tls13_pct']:>10}")
    print(f"\nCompanies with product hosts: {with_product}")
    print(f"Apex is PQ-ready but >=1 product host is NOT: {len(gap_domains)} "
          f"({summary['apex_pq_but_product_host_not_pct_of_domains_with_product_hosts']}%)")
    print(f"\nSaved: {args.out}")
    if args.summary_json:
        args.summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"Saved: {args.summary_json}")
    print("Reminder: publish aggregate numbers only; never per-company results.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
