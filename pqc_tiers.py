#!/usr/bin/env python3
"""
pqc_tiers.py - Shared risk-tier vocabulary for Ciphermap.

Ciphermap deliberately does NOT use school-style letter grades (A-F).
A letter grade on someone else's domain reads as public shaming, and a
"C" for TLS 1.3 + X25519 (the norm on most of the internet) is not a
fair technical judgement. Instead every scanner reports one of five
neutral, action-oriented tiers.
"""

from __future__ import annotations

# slug -> (short label, one-line meaning)
TIERS: dict[str, tuple[str, str]] = {
    "ready": (
        "PQ-Ready",
        "Hybrid post-quantum key exchange or PQC primitives in place; no hygiene issues found.",
    ),
    "upgrade": (
        "Upgrade Recommended",
        "Sound classical cryptography today; plan hybrid PQC adoption as part of normal upgrades.",
    ),
    "action": (
        "Action Required",
        "Legacy configuration (e.g. TLS 1.2-only) or items that need a human review.",
    ),
    "fix_now": (
        "Fix Now",
        "Broken or deprecated cryptography in a security-relevant position (weak keys, expired certs, committed private keys).",
    ),
    "unknown": (
        "Unknown",
        "The scan could not complete; no conclusion should be drawn.",
    ),
}

# Ordering used when combining several layers into one overall tier (worst wins).
TIER_ORDER = ["ready", "upgrade", "action", "fix_now"]


def label(tier: str) -> str:
    return TIERS.get(tier, TIERS["unknown"])[0]


def meaning(tier: str) -> str:
    return TIERS.get(tier, TIERS["unknown"])[1]


def worst(*tiers: str) -> str:
    known = [t for t in tiers if t in TIER_ORDER]
    if not known:
        return "unknown"
    return max(known, key=TIER_ORDER.index)
