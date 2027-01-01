#!/usr/bin/env python3
"""Compare normalized, provenance-bearing XNU interface inventories.

This tool compares supplied metadata only. It does not extract interfaces from
firmware, infer missing data, or certify kernel compatibility.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path

class InventoryError(ValueError):
    pass

ROLES = ("a9_target", "a8_kernel_donor", "a13_userspace_donor")
COLLECTIONS = ("syscalls", "kpi_symbols", "mig_routines", "structures")

def load(path, expected_role):
    try:
        raw = Path(path).read_bytes()
        obj = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InventoryError(f"Cannot read {path}: {exc}") from exc
    if not isinstance(obj, dict) or obj.get("tool") != "Phoenix XNU Interface Inventory":
        raise InventoryError(f"{path}: unexpected report tool")
    if obj.get("role") != expected_role:
        raise InventoryError(f"{path}: expected role {expected_role!r}")
    if obj.get("schema_version") != 1:
        raise InventoryError(f"{path}: unsupported schema_version")
    source = obj.get("source")
    if not isinstance(source, dict) or not source.get("artifact") or not source.get("sha256"):
        raise InventoryError(f"{path}: source.artifact and source.sha256 are required")
    digest = source["sha256"]
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
        raise InventoryError(f"{path}: source.sha256 must be a 64-character hex digest")
    for key in COLLECTIONS:
        if not isinstance(obj.get(key), list):
            raise InventoryError(f"{path}: {key} must be an array")
    return {"path": str(path), "report_sha256": hashlib.sha256(raw).hexdigest(), "data": obj}

def normalized_key(kind, row):
    if not isinstance(row, dict):
        raise InventoryError(f"{kind} entries must be objects")
    fields = {"syscalls": ("number", "name"), "kpi_symbols": ("name",),
              "mig_routines": ("subsystem", "routine_id", "name"),
              "structures": ("name",)}[kind]
    vals = tuple(row.get(f) for f in fields)
    if any(v is None or v == "" for v in vals):
        raise InventoryError(f"{kind} entry missing identity field(s) {fields}")
    return vals

def index(data, kind):
    result = {}
    for row in data[kind]:
        key = normalized_key(kind, row)
        if key in result:
            raise InventoryError(f"duplicate {kind} identity: {key}")
        result[key] = row
    return result

def compare(left, right):
    output = {}
    for kind in COLLECTIONS:
        a, b = index(left["data"], kind), index(right["data"], kind)
        common = sorted(set(a) & set(b), key=str)
        only_a = sorted(set(a) - set(b), key=str)
        only_b = sorted(set(b) - set(a), key=str)
        changed = []
        if kind == "structures":
            for key in common:
                if a[key].get("size") != b[key].get("size") or a[key].get("fields") != b[key].get("fields"):
                    changed.append({"identity": key, "left_size": a[key].get("size"),
                                    "right_size": b[key].get("size"),
                                    "left_fields": a[key].get("fields"),
                                    "right_fields": b[key].get("fields")})
        output[kind] = {"left_count": len(a), "right_count": len(b),
                        "shared": [list(x) for x in common],
                        "left_only": [list(x) for x in only_a],
                        "right_only": [list(x) for x in only_b],
                        "structure_layout_differences": changed}
    return output

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--a9", required=True, help="A9 target normalized inventory JSON")
    p.add_argument("--a8", required=True, help="A8 kernel donor normalized inventory JSON")
    p.add_argument("--a13", required=True, help="A13 userspace donor normalized inventory JSON")
    p.add_argument("-o", "--output", help="write JSON report here (default: stdout)")
    args = p.parse_args()
    try:
        reports = {role: load(path, role) for role, path in
                   (("a9_target", args.a9), ("a8_kernel_donor", args.a8), ("a13_userspace_donor", args.a13))}
        pairs = {}
        for left, right in (("a8_kernel_donor", "a9_target"),
                            ("a8_kernel_donor", "a13_userspace_donor"),
                            ("a13_userspace_donor", "a9_target")):
            pairs[left + "_vs_" + right] = compare(reports[left], reports[right])
        result = {"schema_version": 1, "tool": "Phoenix XNU Interface Comparison",
                  "status": "inventory_comparison_only",
                  "inputs": {k: {"path": v["path"], "report_sha256": v["report_sha256"],
                                 "source": v["data"]["source"]} for k, v in reports.items()},
                  "pairs": pairs,
                  "limitations": [
                    "Inputs are normalized inventories supplied by the researcher; this tool does not extract data from IPSW, kernelcache, or XNU source.",
                    "A shared syscall number/name, KPI symbol, MIG routine, or structure name is not proof of ABI or runtime compatibility.",
                    "Structure comparison is limited to supplied size and fields metadata; packing, alignment, conditional compilation, pointer width, and semantic meaning are not inferred.",
                    "KPI symbol presence does not establish provider identity, symbol version, export visibility, dependency resolution, or loadability.",
                    "Missing entries may reflect incomplete extraction rather than absence in the binary; provenance and coverage must be reviewed.",
                    "No firmware patching, signing, boot-chain, or runtime validation is performed."
                  ]}
        rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
    except InventoryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
