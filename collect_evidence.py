#!/usr/bin/env python3
"""
collect_evidence.py - One-command, customer-run Ciphermap assessment.

Designed for "customer-run mode": the client runs this on THEIR machine (no
credentials, code or IAM access ever leave their hands) and sends back only
the resulting ZIP of JSON/CBOM files. You then turn it into the report with
generate_audit_report.py.

Usage (client side):
    python3 collect_evidence.py --domain api.example.com --repo ./payments-service
    python3 collect_evidence.py --domain api.example.com --repo ./svc --aws-region us-east-1 --aws-profile readonly

Output:
    ciphermap-output/
        tls.json, tls-cbom.json
        repo.json, repo-cbom.json
        aws.json, aws-cbom.json          (only if --aws-region given)
        merged-cbom.json                 (unified CycloneDX v1.6 CBOM)
        README.txt                       (what is inside / what is not)
    ciphermap-output.zip                 (send this file back)

What the ZIP contains: algorithm names, key sizes, certificate metadata, file
paths + line numbers of crypto calls, KMS/ACM ARNs. It contains NO source code,
NO private keys and NO secrets.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from dataclasses import asdict
from pathlib import Path

import pqc_scan
import pqc_tiers
import repo_cbom_scan

README_TXT = """Ciphermap evidence bundle
=========================

Files:
  tls.json / tls-cbom.json     Public TLS handshake results for the domain scanned
  repo.json / repo-cbom.json   Crypto calls found in the repository (file + line, no code)
  aws.json / aws-cbom.json     KMS key specs and ACM certificate metadata (if requested)
  merged-cbom.json             All of the above as one CycloneDX v1.6 CBOM

Not included: source code, private keys, secrets, AWS credentials.
Review the files before sending if your policy requires it - they are plain JSON.
"""


def _write(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run all Ciphermap scanners locally and bundle the results.")
    ap.add_argument("--domain", help="Public hostname to check, e.g. api.example.com")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--repo", type=Path, help="Path to a local repository checkout")
    ap.add_argument("--aws-region", help="AWS region for the read-only KMS/ACM inventory")
    ap.add_argument("--aws-profile", help="AWS CLI profile (use one limited to the read-only policy)")
    ap.add_argument("--out", type=Path, default=Path("ciphermap-output"))
    args = ap.parse_args()

    if not (args.domain or args.repo or args.aws_region):
        ap.error("Give at least one of --domain, --repo or --aws-region.")

    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    cboms: list[dict] = []
    summary: list[str] = []

    if args.domain:
        print(f"[1/3] Scanning TLS on {args.domain}:{args.port} ...")
        tls = pqc_scan.scan_host(args.domain, args.port)
        _write(out / "tls.json", asdict(tls))
        if tls.error:
            summary.append(f"TLS   : could not scan ({tls.error})")
        else:
            c = pqc_scan.to_cyclonedx_cbom(tls)
            _write(out / "tls-cbom.json", c)
            cboms.append(c)
            summary.append(f"TLS   : {pqc_tiers.label(tls.tier)} - {tls.risk_status}")

    if args.repo:
        print(f"[2/3] Scanning repository {args.repo} ...")
        repo = repo_cbom_scan.scan_directory(args.repo)
        repo.target_path = args.repo.resolve().name  # don't leak the client's local directory layout
        _write(out / "repo.json", asdict(repo))
        c = repo_cbom_scan.to_cyclonedx_cbom(repo)
        _write(out / "repo-cbom.json", c)
        cboms.append(c)
        summary.append(f"Repo  : {pqc_tiers.label(repo.tier)} - {repo.risk_status} ({repo.files_scanned} files)")

    if args.aws_region:
        print(f"[3/3] Reading AWS KMS/ACM metadata in {args.aws_region} (read-only) ...")
        try:
            import aws_pqc_scan
            aws = aws_pqc_scan.scan_aws_region(args.aws_region, profile=args.aws_profile)
            _write(out / "aws.json", asdict(aws))
            c = aws_pqc_scan.to_cyclonedx_cbom(aws)
            _write(out / "aws-cbom.json", c)
            cboms.append(c)
            summary.append(f"AWS   : {pqc_tiers.label(aws.tier)} - {aws.risk_status}")
        except Exception as exc:  # missing boto3, credentials, or permissions
            summary.append(f"AWS   : skipped ({exc})")

    if cboms:
        _write(out / "merged-cbom.json", repo_cbom_scan.merge_cboms(cboms, app_name="ciphermap-assessment"))
    (out / "README.txt").write_text(README_TXT, encoding="utf-8")

    archive = shutil.make_archive(str(out), "zip", root_dir=out)
    print("\n=== Summary ===")
    for line in summary:
        print("  " + line)
    print(f"\nBundle ready: {archive}\nSend this ZIP back. It contains no source code, keys or secrets.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
