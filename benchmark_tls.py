#!/usr/bin/env python3
"""
benchmark_tls.py - Passive Multi-Domain TLS & PQC Readiness Benchmark Script
Concurrently scans a list of domains using pqc_scan.py, exports a CSV dataset,
and prints aggregate PQC readiness statistics for blog posts and launch threads.

Publishing etiquette: share AGGREGATE numbers only ("X of 129 B2B SaaS domains
negotiate hybrid PQC"). Do not publish or send per-company results to people who
did not ask for them. The CSV is for your own analysis.

Usage:
    python3 benchmark_tls.py --domains domains.txt --out benchmark_results.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Iterable

import pqc_scan
import pqc_tiers

DEFAULT_DOMAINS = [
    "cloudflare.com",
    "google.com",
    "github.com",
    "stripe.com",
    "shopify.com",
    "anthropic.com",
    "openai.com",
    "microsoft.com",
]

CSV_FIELDS = [
    "host",
    "port",
    "tier",
    "risk_status",
    "tls_version",
    "cipher_suite",
    "key_exchange_group",
    "pqc_key_exchange",
    "pqc_probe_ok",
    "cert_key_algorithm",
    "cert_key_bits",
    "cert_sig_hash",
    "cert_days_remaining",
    "error",
]


def parse_target(line: str) -> tuple[str, int]:
    raw = line.strip()
    if raw.startswith("http://") or raw.startswith("https://"):
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0]
    if ":" in raw:
        host, port_str = raw.rsplit(":", 1)
        return host.strip(), int(port_str)
    return raw.strip(), 443


def load_domains(path: Path) -> list[tuple[str, int]]:
    targets: list[tuple[str, int]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        targets.append(parse_target(clean))
    return targets


def run_benchmark(
    targets: Iterable[tuple[str, int]],
    workers: int = 12,
    timeout: float = 5.0,
    verify_cert: bool = True,
) -> tuple[list[pqc_scan.ScanResult], dict]:
    target_list = list(targets)
    results: list[pqc_scan.ScanResult] = []

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        future_map = {
            pool.submit(pqc_scan.scan_host, host, port, timeout, verify_cert): (host, port)
            for host, port in target_list
        }
        for fut in as_completed(future_map):
            results.append(fut.result())

    # Sort deterministically by host
    results.sort(key=lambda r: (r.host, r.port))

    successful = [r for r in results if not r.error]
    failed = [r for r in results if r.error]
    total_ok = len(successful)

    tiers = Counter(pqc_tiers.label(r.tier) for r in successful)
    tls_versions = Counter(r.tls_version or "Unknown" for r in successful)
    cert_algs = Counter(f"{r.cert_key_algorithm} ({r.cert_key_bits}-bit)" for r in successful)
    pqc_ready_count = sum(1 for r in successful if r.pqc_key_exchange)
    tls13_count = sum(1 for r in successful if r.tls_version == "TLSv1.3")
    fix_now_count = sum(1 for r in successful if r.tier == "fix_now")
    # TLS 1.2-only servers can't answer a TLS 1.3 PQC probe; that is a clear "no", not "unclear".
    pqc_unknown_count = sum(1 for r in successful if not r.pqc_probe_ok and r.tls_version == "TLSv1.3")

    summary = {
        "total_targets": len(results),
        "successful_scans": total_ok,
        "failed_scans": len(failed),
        "pqc_ready_count": pqc_ready_count,
        "pqc_ready_pct": round((pqc_ready_count / total_ok) * 100, 1) if total_ok else 0.0,
        "tls13_count": tls13_count,
        "tls13_pct": round((tls13_count / total_ok) * 100, 1) if total_ok else 0.0,
        "fix_now_count": fix_now_count,
        "fix_now_pct": round((fix_now_count / total_ok) * 100, 1) if total_ok else 0.0,
        "pqc_probe_inconclusive_count": pqc_unknown_count,
        "tier_distribution": dict(sorted(tiers.items())),
        "tls_versions": dict(tls_versions),
        "certificate_algorithms": dict(cert_algs),
    }
    return results, summary


def write_csv(results: list[pqc_scan.ScanResult], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for r in results:
            writer.writerow({
                "host": r.host,
                "port": r.port,
                "tier": pqc_tiers.label(r.tier),
                "risk_status": r.risk_status,
                "tls_version": r.tls_version or "",
                "cipher_suite": r.cipher_suite or "",
                "key_exchange_group": r.key_exchange_group or "",
                "pqc_key_exchange": r.pqc_key_exchange,
                "pqc_probe_ok": r.pqc_probe_ok,
                "cert_key_algorithm": r.cert_key_algorithm or "",
                "cert_key_bits": r.cert_key_bits or "",
                "cert_sig_hash": r.cert_sig_hash or "",
                "cert_days_remaining": r.cert_days_remaining if r.cert_days_remaining is not None else "",
                "error": r.error or "",
            })


def print_summary(summary: dict) -> None:
    print("\n=== Passive PQC TLS Benchmark Summary ===")
    print(f"Targets Attempted: {summary['total_targets']}")
    print(f"Successful Scans:  {summary['successful_scans']} (Failed: {summary['failed_scans']})")
    print(f"Hybrid PQC Ready:  {summary['pqc_ready_count']} ({summary['pqc_ready_pct']}%)")
    print(f"TLS 1.3 Enabled:   {summary['tls13_count']} ({summary['tls13_pct']}%)")
    print(f"Fix Now tier:      {summary['fix_now_count']} ({summary['fix_now_pct']}%)")
    print(f"PQC probe unclear: {summary['pqc_probe_inconclusive_count']} (re-run these before quoting numbers)")
    print(f"Tier Breakdown:    {summary['tier_distribution']}")
    print(f"Cert Algorithms:   {summary['certificate_algorithms']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a passive TLS & PQC readiness benchmark across multiple domains.")
    parser.add_argument("--domains", type=Path, help="Path to newline-separated list of domains (default: built-in sample list)")
    parser.add_argument("--out", type=Path, default=Path("benchmark_results.csv"), help="Output CSV path")
    parser.add_argument("--summary-json", type=Path, default=None, help="Optional path to save summary stats JSON")
    parser.add_argument("--workers", type=int, default=8, help="Concurrent worker threads (default: 8; keep it polite)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-host socket timeout in seconds")
    parser.add_argument("--insecure", action="store_true", help="Skip certificate trust verification")
    args = parser.parse_args()

    targets = load_domains(args.domains) if args.domains else [(d, 443) for d in DEFAULT_DOMAINS]
    results, summary = run_benchmark(
        targets,
        workers=args.workers,
        timeout=args.timeout,
        verify_cert=not args.insecure,
    )
    write_csv(results, args.out)
    if args.summary_json:
        args.summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print_summary(summary)
    print(f"\nSaved CSV to: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
