#!/usr/bin/env python3
"""Select candidate BuildIdentities from a Phoenix IPSW Inspector report.

Selection is deterministic metadata filtering only. A unique candidate is not
proof that the identity is correct for a physical device or restore operation.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path

EXPECTED_TOOL = "Phoenix IPSW Evidence Inspector"

class SelectionError(ValueError):
    pass

def load_report(path: Path):
    try:
        raw = path.read_bytes()
        report = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SelectionError(f"cannot read inspector report {path}: {exc}") from exc
    if not isinstance(report, dict) or report.get("tool") != EXPECTED_TOOL:
        raise SelectionError(f"{path}: expected {EXPECTED_TOOL} JSON")
    manifest = report.get("build_manifest")
    if not isinstance(manifest, dict):
        raise SelectionError("report is missing build_manifest object")
    identities = manifest.get("build_identities")
    if not isinstance(identities, list):
        raise SelectionError("report has no build_identities array; regenerate it with the enhanced IPSW Inspector")
    return raw, report, manifest, identities

def select(identities, board_config=None, device_class=None, variant=None, restore_behavior=None, required_components=()):
    candidates, rejected = [], []
    for pos, item in enumerate(identities):
        if not isinstance(item, dict):
            rejected.append({"position": pos, "reason": "malformed identity object"})
            continue
        checks = {
            "board_config": board_config,
            "device_class": device_class,
            "variant": variant,
            "restore_behavior": restore_behavior,
        }
        mismatch = [key for key, expected in checks.items()
                    if expected is not None and item.get(key) != expected]
        components = item.get("component_names", [])
        if not isinstance(components, list):
            components = []
        missing_components = sorted(set(required_components) - set(x for x in components if isinstance(x, str)))
        if mismatch or missing_components:
            rejected.append({"index": item.get("index", pos), "mismatched_fields": mismatch,
                             "missing_required_components": missing_components})
            continue
        candidates.append(item)
    return candidates, rejected

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report", required=True, type=Path, help="Phoenix IPSW Evidence Inspector JSON")
    p.add_argument("--product-type", help="assert that this ProductType is listed globally in SupportedProductTypes")
    p.add_argument("--board-config")
    p.add_argument("--device-class")
    p.add_argument("--variant")
    p.add_argument("--restore-behavior")
    p.add_argument("--require-component", action="append", default=[], help="required Manifest component name; repeatable")
    p.add_argument("--out", type=Path, default=Path("phoenix-build-identity-selection.json"))
    a = p.parse_args(argv)
    try:
        raw, report, manifest, identities = load_report(a.report)
        supported = manifest.get("supported_product_types", [])
        if not isinstance(supported, list):
            supported = []
        product_type_present = None if a.product_type is None else a.product_type in supported
        candidates, rejected = select(identities, a.board_config, a.device_class, a.variant,
                                      a.restore_behavior, a.require_component)
        if product_type_present is False:
            candidates = []
        if len(candidates) == 1:
            status = "single_candidate"
        elif len(candidates) > 1:
            status = "ambiguous_multiple_candidates"
        else:
            status = "no_candidate"
        result = {
          "schema_version": 1,
          "tool": "Phoenix BuildIdentity Selector",
          "status": status,
          "input": {"report_path": str(a.report), "report_sha256": hashlib.sha256(raw).hexdigest(),
                    "ipsw_sha256": report.get("ipsw", {}).get("sha256"),
                    "build_manifest_sha256": manifest.get("sha256"),
                    "product_version": manifest.get("product_version"),
                    "product_build_version": manifest.get("product_build_version")},
          "requested_filters": {"product_type": a.product_type, "board_config": a.board_config,
                                "device_class": a.device_class, "variant": a.variant,
                                "restore_behavior": a.restore_behavior,
                                "required_components": sorted(set(a.require_component))},
          "product_type_supported_globally": product_type_present,
          "candidate_count": len(candidates),
          "candidates": candidates,
          "rejected_identity_summaries": rejected,
          "interpretation": [
            "Selection is a metadata filter over BuildIdentities supplied by the inspector.",
            "A single candidate is not proof of physical-device suitability, complete component availability, signature validity, or restore compatibility.",
            "ProductType is checked against the manifest's global SupportedProductTypes list; BuildIdentity-specific matching is based on the fields present in each identity.",
            "No candidate may mean filters are too narrow, the report is incomplete, or the requested identity is absent."
          ],
          "limitations": [
            "The selector does not access a device, query ECID, personalize firmware, inspect TSS tickets, or validate restore behavior.",
            "Component names are inventory labels only; component payloads and digest semantics are not validated.",
            "No firmware is modified, decrypted, patched, signed, executed, or restored."
          ]
        }
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Status:", status)
        print("Candidates:", len(candidates))
        print("Report written:", a.out)
        return 0 if status == "single_candidate" else 1
    except SelectionError as exc:
        print("phoenix-build-identity-selector: error:", exc, file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
