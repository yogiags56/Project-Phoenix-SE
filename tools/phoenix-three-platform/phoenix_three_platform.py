#!/usr/bin/env python3
"""Compare three Phoenix firmware inventory reports and enforce matched donor OS versions.

Python 3.10+, standard library only. Reads Phoenix Firmware Inspector JSON
reports and writes a metadata-only comparison. It never opens IPSWs or changes
firmware. A matching donor ProductVersion is a release-selection check, not a
compatibility verdict.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


class InventoryError(ValueError):
    pass


def load_report(path: Path, label: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InventoryError(f"{label}: cannot read JSON report {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise InventoryError(f"{label}: report root must be an object")
    if data.get("tool") != "Phoenix Firmware Inspector":
        raise InventoryError(f"{label}: expected a Phoenix Firmware Inspector report")
    return data


def platform_summary(label: str, path: Path, report: dict[str, Any]) -> dict[str, Any]:
    product_types = report.get("supported_product_types")
    if not isinstance(product_types, list):
        product_types = []
    return {
        "role": label,
        "report_path": str(path),
        "product_version": report.get("product_version"),
        "build_version": report.get("product_build_version"),
        "supported_product_types": sorted(x for x in product_types if isinstance(x, str)),
        "build_manifest_sha256": report.get("manifest_sha256"),
        "ipsw_sha256": report.get("source_sha256"),
        "identity_count": report.get("identity_count"),
    }


def compare(target_path: Path, audioos_path: Path, ios_path: Path) -> dict[str, Any]:
    target_report = load_report(target_path, "target_a9")
    audioos_report = load_report(audioos_path, "donor_kernel_a8")
    ios_report = load_report(ios_path, "donor_userspace_a13")

    platforms = {
        "target_a9": platform_summary("native_target", target_path, target_report),
        "donor_kernel_a8": platform_summary("kernel_research_donor", audioos_path, audioos_report),
        "donor_userspace_a13": platform_summary("userspace_research_donor", ios_path, ios_report),
    }

    audioos_version = platforms["donor_kernel_a8"]["product_version"]
    ios_version = platforms["donor_userspace_a13"]["product_version"]
    missing = [
        name for name, item in platforms.items()
        if not isinstance(item["product_version"], str) or not item["product_version"].strip()
    ]
    missing_hashes = [
        name for name, item in platforms.items()
        if not isinstance(item["build_manifest_sha256"], str) or not item["build_manifest_sha256"].strip()
    ]

    if missing:
        donor_pair_status = "incomplete"
        reason = "One or more ProductVersion values are missing; donor version equality cannot be verified."
    elif audioos_version != ios_version:
        donor_pair_status = "mismatch"
        reason = "AudioOS and iOS ProductVersion strings differ; this donor pair violates the synchronized release policy."
    else:
        donor_pair_status = "matched"
        reason = "AudioOS and iOS ProductVersion strings match exactly, including the patch component."

    return {
        "schema_version": 1,
        "tool": "Phoenix Three-Platform Compatibility Inventory",
        "status": donor_pair_status,
        "donor_release_policy": {
            "rule": "AudioOS and iOS donor ProductVersion strings must match exactly.",
            "audioos_product_version": audioos_version,
            "ios_product_version": ios_version,
            "exact_match": donor_pair_status == "matched",
            "reason": reason,
        },
        "platforms": platforms,
        "evidence_quality": {
            "missing_product_version_reports": missing,
            "missing_build_manifest_hash_reports": missing_hashes,
            "note": "Manifest hashes identify inspected manifests but do not authenticate firmware or establish compatibility.",
        },
        "interpretation": [
            "The target A9 firmware version is recorded independently and is not required to match either donor version.",
            "AudioOS and iOS build numbers, build trains, ProductTypes, board identities, manifests and IPSW hashes are expected to be product-specific and are not compared for equality.",
            "A matched donor release pair is only an acquisition/provenance prerequisite. It does not establish kernel, userspace, ABI, driver, boot or hardware compatibility.",
            "No firmware is extracted, decrypted, patched, signed, executed or restored by this tool.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inventory A9 target and enforce synchronized A8/A13 donor release versions")
    parser.add_argument("--target-a9", required=True, type=Path, help="Phoenix Firmware Inspector JSON for iPhone SE 2016")
    parser.add_argument("--donor-audioos-a8", required=True, type=Path, help="Inspector JSON for HomePod Gen 1 AudioOS")
    parser.add_argument("--donor-ios-a13", required=True, type=Path, help="Inspector JSON for iPhone SE 2020 iOS")
    parser.add_argument("--out", type=Path, default=Path("phoenix-three-platform-inventory.json"))
    args = parser.parse_args(argv)
    try:
        result = compare(args.target_a9, args.donor_audioos_a8, args.donor_ios_a13)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Donor release pair:", result["status"])
        print("AudioOS:", result["donor_release_policy"]["audioos_product_version"])
        print("iOS:", result["donor_release_policy"]["ios_product_version"])
        print("Report written:", args.out)
        return 0 if result["status"] == "matched" else 1
    except InventoryError as exc:
        print("phoenix-three-platform: error:", exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
