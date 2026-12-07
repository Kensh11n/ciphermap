#!/usr/bin/env python3
"""
aws_pqc_scan.py - Week 3 Read-Only AWS KMS & Certificate Manager (ACM) PQC Inventory Scanner
Inspects AWS KMS key metadata and ACM certificates using strictly read-only metadata APIs
(kms:ListKeys, kms:DescribeKey, acm:ListCertificates, acm:DescribeCertificate) and outputs
an OWASP CycloneDX v1.6 CBOM JSON and PQC readiness scorecard.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

import pqc_tiers

READ_ONLY_IAM_POLICY: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CiphermapReadOnlyCryptoInventory",
            "Effect": "Allow",
            "Action": [
                "kms:ListKeys",
                "kms:DescribeKey",
                "acm:ListCertificates",
                "acm:DescribeCertificate",
            ],
            "Resource": "*",
        }
    ],
}

# AWS KMS KeySpec -> (algorithm_label, primitive, quantum_safe, severity, note)
KMS_KEY_SPEC_MAP: dict[str, tuple[str, str, bool, str, str]] = {
    "SYMMETRIC_DEFAULT": (
        "AES-256-GCM",
        "ae",
        True,
        "info",
        "Symmetric 256-bit key remains quantum-resistant (CNSA 2.0 aligned).",
    ),
    "HMAC_256": ("HMAC-SHA256", "mac", True, "info", "Quantum-resistant symmetric MAC."),
    "HMAC_384": ("HMAC-SHA384", "mac", True, "info", "Quantum-resistant symmetric MAC."),
    "HMAC_512": ("HMAC-SHA512", "mac", True, "info", "Quantum-resistant symmetric MAC."),
    "ML_DSA_44": ("ML-DSA-44", "signature", True, "pass", "NIST FIPS 204 post-quantum digital signature key."),
    "ML_DSA_65": ("ML-DSA-65", "signature", True, "pass", "NIST FIPS 204 post-quantum digital signature key."),
    "ML_DSA_87": ("ML-DSA-87", "signature", True, "pass", "NIST FIPS 204 post-quantum digital signature key."),
    "RSA_2048": (
        "RSA-2048",
        "pke",
        False,
        "warning",
        "Quantum-vulnerable RSA key; deprecated after 2030 under NIST IR 8547.",
    ),
    "RSA_3072": (
        "RSA-3072",
        "pke",
        False,
        "warning",
        "Quantum-vulnerable RSA key; deprecated after 2030 under NIST IR 8547.",
    ),
    "RSA_4096": (
        "RSA-4096",
        "pke",
        False,
        "warning",
        "Quantum-vulnerable RSA key; deprecated after 2030 under NIST IR 8547.",
    ),
    "ECC_NIST_P256": (
        "ECDSA-P256",
        "signature",
        False,
        "warning",
        "Quantum-vulnerable elliptic-curve key; plan migration to ML-DSA (FIPS 204).",
    ),
    "ECC_NIST_P384": (
        "ECDSA-P384",
        "signature",
        False,
        "warning",
        "Quantum-vulnerable elliptic-curve key; plan migration to ML-DSA (FIPS 204).",
    ),
    "ECC_NIST_P521": (
        "ECDSA-P521",
        "signature",
        False,
        "warning",
        "Quantum-vulnerable elliptic-curve key; plan migration to ML-DSA (FIPS 204).",
    ),
    "ECC_SECG_P256K1": (
        "ECDSA-secp256k1",
        "signature",
        False,
        "warning",
        "Quantum-vulnerable elliptic-curve key; plan migration to ML-DSA (FIPS 204).",
    ),
}


@dataclass
class CloudCryptoAsset:
    service: str        # "kms" or "acm"
    region: str
    resource_id: str    # ARN or KeyId
    name: str           # Domain name or key description/ID
    algorithm: str
    primitive: str
    asset_type: str     # "related-crypto-material" or "certificate"
    state: str
    in_use: bool
    quantum_safe: bool
    severity: str       # "critical", "warning", "info", "pass"
    code: str
    title: str
    recommendation: str
    not_after: Optional[str] = None


@dataclass
class AwsScanResult:
    region: str
    scanned_at: str
    kms_keys_scanned: int = 0
    acm_certs_scanned: int = 0
    assets: list[CloudCryptoAsset] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)
    tier: str = "ready"
    risk_status: str = "No Quantum-Vulnerable Cloud Assets Found"


def _iter_kms_keys(kms_client: Any) -> list[str]:
    key_ids: list[str] = []
    marker: Optional[str] = None
    while True:
        kwargs: dict[str, Any] = {"Limit": 100}
        if marker:
            kwargs["Marker"] = marker
        resp = kms_client.list_keys(**kwargs)
        for item in resp.get("Keys", []):
            if "KeyId" in item:
                key_ids.append(item["KeyId"])
        if not resp.get("Truncated"):
            break
        marker = resp.get("NextMarker")
        if not marker:
            break
    return key_ids


def _iter_acm_certs(acm_client: Any) -> list[str]:
    arns: list[str] = []
    next_token: Optional[str] = None
    while True:
        kwargs: dict[str, Any] = {"MaxItems": 100}
        if next_token:
            kwargs["NextToken"] = next_token
        resp = acm_client.list_certificates(**kwargs)
        for item in resp.get("CertificateSummaryList", []):
            if "CertificateArn" in item:
                arns.append(item["CertificateArn"])
        next_token = resp.get("NextToken")
        if not next_token:
            break
    return arns


def scan_kms(kms_client: Any, region: str, include_aws_managed: bool = False) -> tuple[int, list[CloudCryptoAsset]]:
    """Inspect AWS KMS key metadata (strictly read-only)."""
    assets: list[CloudCryptoAsset] = []
    key_ids = _iter_kms_keys(kms_client)
    scanned = 0

    for key_id in key_ids:
        meta = kms_client.describe_key(KeyId=key_id).get("KeyMetadata", {})
        if not include_aws_managed and meta.get("KeyManager") == "AWS":
            continue

        scanned += 1
        key_state = meta.get("KeyState", "Unknown")
        key_spec = meta.get("KeySpec") or meta.get("CustomerMasterKeySpec") or "SYMMETRIC_DEFAULT"
        arn = meta.get("Arn", key_id)
        desc = meta.get("Description") or key_id
        in_use = key_state == "Enabled"

        if key_spec in KMS_KEY_SPEC_MAP:
            alg, prim, qsafe, severity, note = KMS_KEY_SPEC_MAP[key_spec]
            code = f"KMS_{key_spec}"
        elif "1024" in key_spec:
            alg, prim, qsafe, severity = key_spec, "pke", False, "critical"
            note = "Weak 1024-bit KMS key detected; rotate immediately."
            code = "KMS_RSA_1024"
        else:
            alg, prim, qsafe, severity = key_spec, "unknown", False, "warning"
            note = f"Unclassified KMS key spec ({key_spec}); verify PQC compliance."
            code = "KMS_UNKNOWN_SPEC"

        if not in_use and severity == "warning":
            severity = "info"

        rec = (
            "No immediate change needed; keep key rotation enabled."
            if qsafe
            else "Inventory in CBOM, avoid new long-lived asymmetric dependencies, and plan migration to NIST FIPS 203/204 keys."
        )
        if severity == "critical":
            rec = "Rotate immediately to RSA-2048/ECDSA or NIST ML-DSA and revoke the weak key."

        assets.append(CloudCryptoAsset(
            service="kms",
            region=region,
            resource_id=arn,
            name=desc,
            algorithm=alg,
            primitive=prim,
            asset_type="related-crypto-material",
            state=key_state,
            in_use=in_use,
            quantum_safe=qsafe,
            severity=severity,
            code=code,
            title=f"KMS key ({alg}, {key_state}): {note}",
            recommendation=rec,
        ))

    return scanned, assets


def scan_acm(acm_client: Any, region: str) -> tuple[int, list[CloudCryptoAsset]]:
    """Inspect AWS Certificate Manager (ACM) certificates (strictly read-only)."""
    assets: list[CloudCryptoAsset] = []
    arns = _iter_acm_certs(acm_client)
    now = datetime.datetime.now(datetime.timezone.utc)

    for arn in arns:
        cert = acm_client.describe_certificate(CertificateArn=arn).get("Certificate", {})
        domain = cert.get("DomainName", arn)
        key_alg = cert.get("KeyAlgorithm", "UNKNOWN")
        status = cert.get("Status", "UNKNOWN")
        in_use_by = cert.get("InUseBy", [])
        in_use = len(in_use_by) > 0
        not_after_dt = cert.get("NotAfter")

        not_after_iso: Optional[str] = None
        is_expired = status == "EXPIRED"
        if isinstance(not_after_dt, datetime.datetime):
            if not_after_dt.tzinfo is None:
                not_after_dt = not_after_dt.replace(tzinfo=datetime.timezone.utc)
            not_after_iso = not_after_dt.isoformat()
            if not_after_dt < now:
                is_expired = True
        elif isinstance(not_after_dt, str):
            not_after_iso = not_after_dt

        if "1024" in key_alg:
            severity = "critical"
            code = "ACM_RSA_1024"
            qsafe = False
            title = f"ACM certificate for {domain} uses weak {key_alg}"
            rec = "Re-issue immediately with RSA-2048 or ECDSA P-256 (ACM does not issue ML-DSA certificates yet)."
        elif is_expired:
            severity = "critical"
            code = "ACM_CERT_EXPIRED"
            qsafe = False
            title = f"ACM certificate for {domain} is expired ({key_alg})"
            rec = "Renew or remove the expired certificate immediately."
        elif any(tag in key_alg.upper() for tag in ("ML_DSA", "MLDSA", "SLH_DSA")):
            severity = "pass"
            code = "ACM_PQC_CERT"
            qsafe = True
            title = f"ACM certificate for {domain} uses PQC algorithm ({key_alg})"
            rec = "Maintain automated renewal and cryptographic agility."
        else:
            severity = "warning" if in_use else "info"
            code = "ACM_QUANTUM_VULNERABLE"
            qsafe = False
            usage_label = f"in use by {len(in_use_by)} resource(s)" if in_use else "not attached"
            title = f"ACM certificate for {domain} uses classical {key_alg} ({usage_label})"
            rec = "No certificate change possible yet (public ML-DSA certs are not issued). Make sure the attached ALB/CloudFront negotiates hybrid X25519MLKEM768, and keep renewal automated."

        assets.append(CloudCryptoAsset(
            service="acm",
            region=region,
            resource_id=arn,
            name=domain,
            algorithm=key_alg,
            primitive="signature",
            asset_type="certificate",
            state=status,
            in_use=in_use,
            quantum_safe=qsafe,
            severity=severity,
            code=code,
            title=title,
            recommendation=rec,
            not_after=not_after_iso,
        ))

    return len(arns), assets


def _grade_aws_scan(res: AwsScanResult) -> None:
    counts = {"critical": 0, "warning": 0, "info": 0, "pass": 0}
    for asset in res.assets:
        counts[asset.severity] = counts.get(asset.severity, 0) + 1
    res.summary = counts

    if counts["critical"] > 0:
        res.tier = "fix_now"
        res.risk_status = "Weak key or expired certificate in use"
    elif counts["warning"] > 0:
        res.tier = "upgrade"
        res.risk_status = (
            "Classical RSA/ECC keys and certificates active (normal today); tracked for PQC migration"
            + (" - PQC already partly adopted" if counts["pass"] > 0 else "")
        )
    elif counts["pass"] > 0:
        res.tier = "ready"
        res.risk_status = "PQC-ready cloud inventory"
    else:
        res.tier = "ready"
        res.risk_status = "No active quantum-vulnerable assets found in scanned region"


def scan_aws_clients(
    kms_client: Any,
    acm_client: Any,
    region: str = "us-east-1",
    include_aws_managed: bool = False,
) -> AwsScanResult:
    """Run read-only KMS and ACM scans using injected or boto3 clients."""
    res = AwsScanResult(
        region=region,
        scanned_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    )
    kms_count, kms_assets = scan_kms(kms_client, region, include_aws_managed=include_aws_managed)
    acm_count, acm_assets = scan_acm(acm_client, region)

    res.kms_keys_scanned = kms_count
    res.acm_certs_scanned = acm_count
    res.assets = kms_assets + acm_assets
    _grade_aws_scan(res)
    return res


def scan_aws_region(region: str = "us-east-1", profile: Optional[str] = None, include_aws_managed: bool = False) -> AwsScanResult:
    """Create boto3 read-only clients and scan the specified AWS region."""
    try:
        import boto3
    except ImportError as exc:
        raise RuntimeError("boto3 is required for live AWS scans. Install it with: pip install boto3") from exc

    session = boto3.Session(profile_name=profile, region_name=region) if profile else boto3.Session(region_name=region)
    kms_client = session.client("kms")
    acm_client = session.client("acm")
    return scan_aws_clients(kms_client, acm_client, region=region, include_aws_managed=include_aws_managed)


def to_cyclonedx_cbom(res: AwsScanResult) -> dict[str, Any]:
    """Convert an AwsScanResult into an OWASP CycloneDX v1.6 CBOM JSON document."""
    components: list[dict[str, Any]] = []
    for idx, asset in enumerate(res.assets, start=1):
        comp: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": f"aws-{asset.service}-{idx}",
            "name": f"{asset.service.upper()}: {asset.name} ({asset.algorithm})",
            "cryptoProperties": {
                "assetType": asset.asset_type,
                "algorithmProperties": {
                    "primitive": asset.primitive,
                    "nistQuantumSecurityLevel": 3 if asset.quantum_safe else 0,
                },
            },
            "evidence": {
                "occurrences": [{"location": asset.resource_id}],
            },
            "properties": [
                {"name": "aws:service", "value": asset.service},
                {"name": "aws:region", "value": asset.region},
                {"name": "aws:state", "value": asset.state},
                {"name": "aws:inUse", "value": str(asset.in_use).lower()},
            ],
        }
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": res.scanned_at,
            "component": {
                "type": "application",
                "name": f"aws-{res.region}",
            },
            "properties": [
                {"name": "pqc:tier", "value": res.tier},
                {"name": "pqc:riskStatus", "value": res.risk_status},
                {"name": "aws:kmsKeysScanned", "value": str(res.kms_keys_scanned)},
                {"name": "aws:acmCertsScanned", "value": str(res.acm_certs_scanned)},
            ],
        },
        "components": components,
    }


def print_report(res: AwsScanResult) -> None:
    print(f"\n=== AWS PQC Inventory Report ({res.region}) ===")
    print(f"KMS Keys Scanned:  {res.kms_keys_scanned}")
    print(f"ACM Certs Scanned: {res.acm_certs_scanned}")
    print(f"Risk Tier:         {pqc_tiers.label(res.tier)} ({res.risk_status})")
    print(
        f"Findings:          {res.summary.get('critical', 0)} critical, "
        f"{res.summary.get('warning', 0)} warning, "
        f"{res.summary.get('info', 0)} info, "
        f"{res.summary.get('pass', 0)} pass"
    )
    if res.assets:
        print("\nAssets:")
        for a in res.assets:
            print(f"  [{a.severity.upper().ljust(8)}] [{a.service.upper()}] {a.title}")
            print(f"             Resource: {a.resource_id}")
            print(f"             Action:   {a.recommendation}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only AWS KMS & ACM PQC inventory scanner (CycloneDX v1.6 CBOM).")
    parser.add_argument("--region", default="us-east-1", help="AWS region to scan (default: us-east-1)")
    parser.add_argument("--profile", default=None, help="Optional AWS CLI profile name")
    parser.add_argument("--include-aws-managed", action="store_true", help="Include AWS-managed KMS keys")
    parser.add_argument("--print-iam-policy", action="store_true", help="Print the minimal read-only IAM policy JSON and exit")
    parser.add_argument("--json", action="store_true", help="Output raw scan JSON")
    parser.add_argument("--cbom", action="store_true", help="Output OWASP CycloneDX v1.6 CBOM JSON")
    args = parser.parse_args()

    if args.print_iam_policy:
        print(json.dumps(READ_ONLY_IAM_POLICY, indent=2))
        return 0

    result = scan_aws_region(
        region=args.region,
        profile=args.profile,
        include_aws_managed=args.include_aws_managed,
    )

    if args.cbom:
        print(json.dumps(to_cyclonedx_cbom(result), indent=2))
    elif args.json:
        print(json.dumps(asdict(result), indent=2))
    else:
        print_report(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
