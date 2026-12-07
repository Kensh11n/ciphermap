#!/usr/bin/env python3
"""
pqc_remediate.py - Verified Post-Quantum TLS Remediation Config Generator
Generates copy-pasteable NGINX, AWS ALB, AWS CloudFront, and Cloudflare snippets
to enable hybrid X25519MLKEM768 (NIST FIPS 203) and disable weak TLS protocols.

Usage:
    python3 pqc_remediate.py api.example.com --platform all
    python3 pqc_remediate.py api.example.com --platform nginx --strict-tls13
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any


def generate_nginx_config(domain: str, strict_tls13: bool = False) -> dict[str, Any]:
    protocols = "TLSv1.3" if strict_tls13 else "TLSv1.3 TLSv1.2"
    ciphers_block = (
        ""
        if strict_tls13
        else "    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n"
             "    ssl_prefer_server_ciphers off;\n"
    )
    snippet = (
        f"# Requires NGINX >= 1.25.1 (for 'http2 on;') built/linked against OpenSSL >= 3.5\n"
        f"server {{\n"
        f"    listen 443 ssl;\n"
        f"    http2 on;\n"
        f"    server_name {domain};\n\n"
        f"    ssl_certificate     /etc/nginx/certs/{domain}.fullchain.pem;\n"
        f"    ssl_certificate_key /etc/nginx/certs/{domain}.privkey.pem;\n\n"
        f"    # Disable SSLv3, TLS 1.0, and TLS 1.1\n"
        f"    ssl_protocols {protocols};\n"
        f"{ciphers_block}"
        f"    # Prioritize NIST FIPS 203 hybrid ML-KEM with classical fallback\n"
        f"    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n\n"
        f"    add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains\" always;\n"
        f"}}\n"
    )
    return {
        "platform": "nginx",
        "title": "NGINX (OpenSSL >= 3.5)",
        "prerequisites": [
            "Verify OpenSSL >= 3.5 with: nginx -V 2>&1 | grep -i openssl (Ubuntu 24.04's stock OpenSSL 3.0 is NOT enough)",
            "On NGINX < 1.25.1 replace 'listen 443 ssl; http2 on;' with 'listen 443 ssl http2;'",
            "Confirm ML-KEM group support with: openssl list -tls-groups -tls1_3",
        ],
        "snippet": snippet,
        "verify_command": f"openssl s_client -connect {domain}:443 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -iE 'Protocol|group|Temp Key'  # needs a local OpenSSL >= 3.5; or simply: python3 pqc_scan.py {domain}",
    }


def generate_aws_alb_config(domain: str, strict_tls13: bool = False) -> dict[str, Any]:
    # Official AWS ALB hybrid post-quantum policy (supports X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)
    policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
    snippet = (
        f"# Terraform — AWS Application Load Balancer HTTPS Listener ({domain})\n"
        f"# Replaces legacy CLI/IaC default (ELBSecurityPolicy-2016-08) with hybrid PQ TLS\n"
        f"resource \"aws_lb_listener\" \"https\" {{\n"
        f"  load_balancer_arn = aws_lb.main.arn\n"
        f"  port              = 443\n"
        f"  protocol          = \"HTTPS\"\n"
        f"  ssl_policy        = \"{policy}\"\n"
        f"  certificate_arn   = aws_acm_certificate.main.arn\n\n"
        f"  default_action {{\n"
        f"    type             = \"forward\"\n"
        f"    target_group_arn = aws_lb_target_group.app.arn\n"
        f"  }}\n"
        f"}}\n\n"
        f"# Or update an existing listener via AWS CLI:\n"
        f"# aws elbv2 modify-listener \\\n"
        f"#   --listener-arn <YOUR_LISTENER_ARN> \\\n"
        f"#   --ssl-policy {policy}\n"
    )
    return {
        "platform": "aws_alb",
        "title": "AWS Application Load Balancer (ALB)",
        "policy": policy,
        "prerequisites": [
            "Note: AWS CLI/Terraform defaults to ELBSecurityPolicy-2016-08 if ssl_policy is omitted.",
            "Enable ALB connection logs to observe negotiated TLS version and ML-KEM key exchange.",
        ],
        "snippet": snippet,
        "verify_command": f"python3 pqc_scan.py {domain}",
    }


def generate_aws_cloudfront_config(domain: str, strict_tls13: bool = False) -> dict[str, Any]:
    min_proto = "TLSv1.3_2025" if strict_tls13 else "TLSv1.2_2021"
    policy_note = (
        "# TLSv1.3_2025 = TLS 1.3 only (drops TLS 1.2 clients).\n"
        if strict_tls13
        else "# TLSv1.2_2021 = TLS 1.2 + 1.3 (broadest compatibility). Use --strict-tls13 for TLS 1.3 only.\n"
    )
    snippet = (
        f"# Terraform — Amazon CloudFront Distribution ({domain})\n"
        f"# Hybrid post-quantum key exchange (X25519MLKEM768) is enabled automatically on\n"
        f"# viewer-to-edge TLS 1.3 connections under every CloudFront security policy.\n"
        f"{policy_note}"
        f"viewer_certificate {{\n"
        f"  acm_certificate_arn      = aws_acm_certificate.cloudfront_us_east_1.arn\n"
        f"  ssl_support_method       = \"sni-only\"\n"
        f"  minimum_protocol_version = \"{min_proto}\"\n"
        f"}}\n"
    )
    return {
        "platform": "aws_cloudfront",
        "title": "Amazon CloudFront",
        "policy": min_proto,
        "prerequisites": [
            "ACM certificates for CloudFront must be issued in us-east-1.",
            "Hybrid PQ key exchange needs no setting; the policy only controls the minimum TLS version.",
            "Use TLSv1.3_2025 (--strict-tls13) only if you can drop TLS 1.2 clients.",
            "A custom certificate is required for the security policy to apply (default *.cloudfront.net certs use TLSv1).",
        ],
        "snippet": snippet,
        "verify_command": f"python3 pqc_scan.py {domain}",
    }


def generate_cloudflare_config(domain: str, strict_tls13: bool = False) -> dict[str, Any]:
    min_tls = "1.3" if strict_tls13 else "1.2"
    snippet = (
        f"# 1. Terraform (cloudflare/cloudflare v5) — Per-hostname Minimum TLS ({domain})\n"
        f"# Cloudflare enables hybrid X25519MLKEM768 automatically on TLS 1.3 edge connections.\n"
        f"resource \"cloudflare_hostname_tls_setting\" \"min_tls\" {{\n"
        f"  zone_id    = var.cloudflare_zone_id\n"
        f"  hostname   = \"{domain}\"\n"
        f"  setting_id = \"min_tls_version\"\n"
        f"  value      = \"{min_tls}\"\n"
        f"}}\n\n"
        f"# 2. Or set zone-wide Minimum TLS Version via Cloudflare REST API:\n"
        f"curl \"https://api.cloudflare.com/client/v4/zones/$ZONE_ID/settings/min_tls_version\" \\\n"
        f"  --request PATCH \\\n"
        f"  --header \"Authorization: Bearer $CLOUDFLARE_API_TOKEN\" \\\n"
        f"  --json '{{\"id\": \"min_tls_version\", \"value\": \"{min_tls}\"}}'\n"
    )
    return {
        "platform": "cloudflare",
        "title": "Cloudflare Edge TLS",
        "min_tls_version": min_tls,
        "prerequisites": [
            "Ensure TLS 1.3 is enabled in Cloudflare Dashboard -> SSL/TLS -> Edge Certificates.",
            "Use SSL/TLS Encryption Mode 'Full (strict)' so origin traffic is also authenticated.",
        ],
        "snippet": snippet,
        "verify_command": f"python3 pqc_scan.py {domain}",
    }


def generate_remediations(domain: str, platform: str = "all", strict_tls13: bool = False) -> list[dict[str, Any]]:
    clean_domain = domain.strip().replace("https://", "").replace("http://", "").split("/")[0]
    builders = {
        "nginx": generate_nginx_config,
        "aws_alb": generate_aws_alb_config,
        "aws_cloudfront": generate_aws_cloudfront_config,
        "cloudflare": generate_cloudflare_config,
    }
    if platform == "all":
        return [fn(clean_domain, strict_tls13=strict_tls13) for fn in builders.values()]
    if platform not in builders:
        raise ValueError(f"Unsupported platform '{platform}'. Choose from: all, {', '.join(builders)}")
    return [builders[platform](clean_domain, strict_tls13=strict_tls13)]


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate verified PQC TLS remediation configs for NGINX, AWS ALB, CloudFront, and Cloudflare.")
    parser.add_argument("domain", help="Target domain (e.g., api.example.com)")
    parser.add_argument(
        "--platform",
        default="all",
        choices=["all", "nginx", "aws_alb", "aws_cloudfront", "cloudflare"],
        help="Target platform (default: all)",
    )
    parser.add_argument("--strict-tls13", action="store_true", help="Enforce TLS 1.3 only (drops TLS 1.2 fallback)")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of formatted text")
    args = parser.parse_args()

    items = generate_remediations(args.domain, platform=args.platform, strict_tls13=args.strict_tls13)
    if args.json:
        print(json.dumps(items, indent=2))
    else:
        for item in items:
            print(f"\n==================== {item['title']} ====================")
            print(item["snippet"].rstrip())
            print(f"\nVerify: {item['verify_command']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
