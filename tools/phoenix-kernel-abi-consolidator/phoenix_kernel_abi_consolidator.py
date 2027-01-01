#!/usr/bin/env python3
"""Consolidate Phoenix research JSON reports into one provenance index.

The consolidator validates JSON/report identity, hashes the exact input bytes,
and summarizes declared statuses. It does not merge semantic claims or score
compatibility. Missing evidence is reported as missing, never as a negative.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

EXPECTED = {
    "kernel_abi": "Phoenix Kernel ABI Evidence Analyzer",
    "kernel_donor": "Phoenix Kernel Donor Analyzer",
    "xnu_interfaces": "Phoenix XNU Interface Comparison",
    "three_platform": "Phoenix Three-Platform Compatibility Inventory",
}
PLATFORM_KEYS = ("target_a9", "donor_kernel_a8", "donor_userspace_a13")

class ConsolidationError(ValueError):
    pass

def read_report(label: str, path: Path, expected_tool: str | None) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        obj = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConsolidationError(f"{label}: cannot read {path}: {exc}") from exc
    if not isinstance(obj, dict):
        raise ConsolidationError(f"{label}: top-level JSON value must be an object")
    tool = obj.get("tool")
    if not isinstance(tool, str) or not tool:
        raise ConsolidationError(f"{label}: missing non-empty tool field")
    if expected_tool and tool != expected_tool:
        raise ConsolidationError(f"{label}: expected tool {expected_tool!r}, got {tool!r}")
    return {"label": label, "path": str(path), "sha256": hashlib.sha256(raw).hexdigest(),
            "tool": tool, "status": obj.get("status", obj.get("indication")),
            "schema_version": obj.get("schema_version"), "data": obj}

def count_inventory(data: dict[str, Any]) -> dict[str, int | None]:
    keys = ("syscalls", "kpi_symbols", "mig_routines", "structures")
    result = {}
    for key in keys:
        value = data.get(key)
        result[key] = len(value) if isinstance(value, list) else None
    return result

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for label in EXPECTED:
        p.add_argument("--" + label.replace("_", "-"), type=Path,
                       help=f"optional {label} JSON report")
    p.add_argument("--inventory", action="append", default=[], metavar="ROLE=PATH",
                   help="XNU interface inventory; repeat for a9_target, a8_kernel_donor, a13_userspace_donor")
    p.add_argument("--extra", action="append", default=[], metavar="LABEL=PATH",
                   help="additional Phoenix JSON report; repeat as needed")
    p.add_argument("--out", type=Path, default=Path("phoenix-kernel-abi-consolidated.json"))
    args = p.parse_args(argv)

    inputs: list[tuple[str, Path, str | None]] = []
    for label in EXPECTED:
        path = getattr(args, label)
        if path is not None:
            inputs.append((label, path, EXPECTED[label]))
    inventory_roles = set()
    for spec in args.inventory:
        if "=" not in spec:
            p.error(f"invalid --inventory {spec!r}; expected ROLE=PATH")
        role, filename = spec.split("=", 1)
        if role not in PLATFORM_KEYS or role in inventory_roles:
            p.error(f"invalid or duplicate inventory role: {role!r}")
        inventory_roles.add(role)
        inputs.append(("xnu_inventory_" + role, Path(filename), "Phoenix XNU Interface Inventory"))
    for spec in args.extra:
        if "=" not in spec:
            p.error(f"invalid --extra {spec!r}; expected LABEL=PATH")
        label, filename = spec.split("=", 1)
        if not label or any(row[0] == label for row in inputs):
            p.error(f"invalid or duplicate extra label: {label!r}")
        inputs.append((label, Path(filename), None))
    if not inputs:
        p.error("provide at least one report")

    try:
        reports = [read_report(label, path, expected) for label, path, expected in inputs]
        labels = [r["label"] for r in reports]
        if len(labels) != len(set(labels)):
            raise ConsolidationError("duplicate report labels")
        inventory_summary = {
            r["label"]: {"role": r["data"].get("role"),
                         "source": r["data"].get("source"),
                         "counts": count_inventory(r["data"])}
            for r in reports if r["tool"] == "Phoenix XNU Interface Inventory"
        }
        result = {
          "schema_version": 1,
          "tool": "Phoenix Kernel ABI Evidence Consolidator",
          "status": "provenance_index_only",
          "report_count": len(reports),
          "reports": [{k: r[k] for k in ("label", "path", "sha256", "tool", "status", "schema_version")} for r in reports],
          "xnu_inventory_summary": inventory_summary,
          "coverage": {
            "kernel_abi_report_present": any(r["tool"] == EXPECTED["kernel_abi"] for r in reports),
            "kernel_donor_report_present": any(r["tool"] == EXPECTED["kernel_donor"] for r in reports),
            "xnu_interface_comparison_present": any(r["tool"] == EXPECTED["xnu_interfaces"] for r in reports),
            "three_platform_inventory_present": any(r["tool"] == EXPECTED["three_platform"] for r in reports),
            "platform_inventory_roles_supplied": sorted(inventory_roles),
            "missing_inventory_roles": sorted(set(PLATFORM_KEYS) - inventory_roles),
          },
          "interpretation": [
            "This report is an index of supplied evidence files, not a merged compatibility analysis.",
            "Input status fields are preserved as labels only and are not promoted into a project-level verdict.",
            "Missing reports or empty inventory collections indicate missing/unprovided evidence, not proven incompatibility or interface absence.",
            "Review each source report, its extraction coverage, and its firmware provenance before drawing conclusions."
          ],
          "limitations": [
            "The consolidator does not verify source artifact hashes against firmware or evidence-set manifests; it hashes the exact JSON report bytes supplied.",
            "It does not parse raw firmware, resolve symbols, compare ABI semantics, or validate boot/runtime behavior.",
            "It does not infer that A8 kernel components, A13 userspace components, or any combination is suitable for A9.",
            "No firmware is modified, decrypted, patched, signed, executed, or restored."
          ]
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Reports indexed:", len(reports))
        print("Status:", result["status"])
        print("Report written:", args.out)
        return 0
    except ConsolidationError as exc:
        print("phoenix-kernel-abi-consolidator: error:", exc, file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
