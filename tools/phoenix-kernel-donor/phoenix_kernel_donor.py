#!/usr/bin/env python3
"""Phoenix Kernel Donor Analyzer: conservative three-platform report comparison.

Consumes existing Phoenix Mach-O, Kernel Collection, and Kext Dependency
Analyzer JSON reports. This is static metadata correlation only; it does not
parse firmware itself or prove that any donor component can boot on A9.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


EXPECTED_TOOLS = {
    "macho": "Phoenix Mach-O Analyzer",
    "kc": "Phoenix Kernel Collection Inspector",
    "kext": "Phoenix Kext Dependency Analyzer",
}
PLATFORMS = ("target_a9", "donor_kernel_a8", "donor_userspace_a13")


class DonorAnalysisError(ValueError):
    pass


def read_report(path: Path, kind: str) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DonorAnalysisError(f"{kind}: cannot read {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("tool") != EXPECTED_TOOLS[kind]:
        raise DonorAnalysisError(f"{path}: expected report tool {EXPECTED_TOOLS[kind]!r}")
    return {"path": str(path), "sha256": hashlib.sha256(raw).hexdigest(), "data": data}


def arch_tuples(report: dict[str, Any], kind: str) -> set[tuple[int, int | None]]:
    result: set[tuple[int, int | None]] = set()
    data = report["data"]
    if kind == "macho":
        slices = data.get("slices", [])
        if not isinstance(slices, list):
            raise DonorAnalysisError("Mach-O slices must be an array")
        for item in slices:
            arch = item.get("architecture", {}) if isinstance(item, dict) else {}
            if isinstance(arch, dict) and isinstance(arch.get("cpu_type"), int):
                result.add((arch["cpu_type"], arch.get("cpu_subtype") if isinstance(arch.get("cpu_subtype"), int) else None))
    else:
        container = data.get("container", {})
        candidates = [container.get("architecture", {})] if isinstance(container, dict) else []
        entries = data.get("entries", [])
        if not isinstance(entries, list):
            raise DonorAnalysisError("Kernel Collection entries must be an array")
        for entry in entries:
            embedded = entry.get("embedded_macho", {}) if isinstance(entry, dict) else {}
            if isinstance(embedded, dict):
                candidates.append(embedded.get("architecture", {}))
        for arch in candidates:
            if isinstance(arch, dict) and isinstance(arch.get("cpu_type"), int):
                result.add((arch["cpu_type"], arch.get("cpu_subtype") if isinstance(arch.get("cpu_subtype"), int) else None))
    return result


def arch_rows(values: set[tuple[int, int | None]]) -> list[dict[str, int | None]]:
    return [{"cpu_type": cpu, "cpu_subtype": subtype} for cpu, subtype in sorted(values, key=lambda x: (x[0], -1 if x[1] is None else x[1]))]


def macho_details(report: dict[str, Any]) -> dict[str, Any]:
    slices = report["data"].get("slices", [])
    uuids, commands, symbols = set(), set(), set()
    for item in slices if isinstance(slices, list) else []:
        macho = item.get("macho", {}) if isinstance(item, dict) else {}
        if not isinstance(macho, dict):
            continue
        if isinstance(macho.get("uuid"), str):
            uuids.add(macho["uuid"])
        for command in macho.get("commands", []):
            if isinstance(command, dict) and isinstance(command.get("command"), str):
                commands.add(command["command"])
        for symbol in macho.get("symbols", []):
            if isinstance(symbol, dict) and isinstance(symbol.get("name"), str):
                symbols.add(symbol["name"])
    return {"uuids": uuids, "load_commands": commands, "symbols": symbols}


def kext_details(report: dict[str, Any]) -> dict[str, Any]:
    data = report["data"]
    bundles = data.get("bundles", [])
    dependencies = data.get("dependencies", [])
    if not isinstance(bundles, list) or not isinstance(dependencies, list):
        raise DonorAnalysisError("Kext bundles and dependencies must be arrays")
    ids = {
        b["bundle_id"].strip()
        for b in bundles
        if isinstance(b, dict) and isinstance(b.get("bundle_id"), str) and b.get("valid", True)
    }
    edges = {
        (e.get("consumer"), e.get("dependency"), str(e.get("required_version")))
        for e in dependencies
        if isinstance(e, dict) and isinstance(e.get("consumer"), str) and isinstance(e.get("dependency"), str)
    }
    return {"bundle_ids": ids, "dependency_edges": edges}


def compare_pair(left: dict[str, Any], right: dict[str, Any], left_name: str, right_name: str) -> dict[str, Any]:
    la, ra = arch_tuples(left["macho"], "macho"), arch_tuples(right["macho"], "macho")
    lk, rk = arch_tuples(left["kc"], "kc"), arch_tuples(right["kc"], "kc")
    lm, rm = macho_details(left["macho"]), macho_details(right["macho"])
    le, re = kext_details(left["kext"]), kext_details(right["kext"])
    return {
        "left": left_name,
        "right": right_name,
        "architecture": {
            "macho": {"left": arch_rows(la), "right": arch_rows(ra), "shared": arch_rows(la & ra)},
            "kernel_collection": {"left": arch_rows(lk), "right": arch_rows(rk), "shared": arch_rows(lk & rk)},
        },
        "macho_metadata": {
            "shared_load_commands": sorted(lm["load_commands"] & rm["load_commands"]),
            "left_only_load_commands": sorted(lm["load_commands"] - rm["load_commands"]),
            "right_only_load_commands": sorted(rm["load_commands"] - lm["load_commands"]),
            "shared_symbol_name_count": len(lm["symbols"] & rm["symbols"]),
            "left_only_symbol_name_count": len(lm["symbols"] - rm["symbols"]),
            "right_only_symbol_name_count": len(rm["symbols"] - lm["symbols"]),
            "uuid_equal": bool(lm["uuids"] and rm["uuids"] and lm["uuids"] == rm["uuids"]),
            "uuid_comparison_available": bool(lm["uuids"] and rm["uuids"]),
        },
        "kext_metadata": {
            "left_bundle_count": len(le["bundle_ids"]),
            "right_bundle_count": len(re["bundle_ids"]),
            "shared_bundle_ids": sorted(le["bundle_ids"] & re["bundle_ids"]),
            "left_only_bundle_ids": sorted(le["bundle_ids"] - re["bundle_ids"]),
            "right_only_bundle_ids": sorted(re["bundle_ids"] - le["bundle_ids"]),
            "shared_dependency_edge_count": len(le["dependency_edges"] & re["dependency_edges"]),
        },
        "interpretation": "Metadata overlap is a research lead only; it does not establish ABI, loadability, driver binding, or hardware compatibility.",
    }


def analyze(inputs: dict[str, dict[str, Path]]) -> dict[str, Any]:
    loaded: dict[str, dict[str, dict[str, Any]]] = {}
    for platform in PLATFORMS:
        loaded[platform] = {kind: read_report(inputs[platform][kind], kind) for kind in EXPECTED_TOOLS}
    pairings = [
        ("donor_kernel_a8", "target_a9"),
        ("donor_kernel_a8", "donor_userspace_a13"),
        ("donor_userspace_a13", "target_a9"),
    ]
    comparisons = [
        compare_pair(loaded[left], loaded[right], left, right)
        for left, right in pairings
    ]
    return {
        "schema_version": 1,
        "tool": "Phoenix Kernel Donor Analyzer",
        "status": "analyzed",
        "platforms": {
            platform: {
                kind: {"path": report["path"], "sha256": report["sha256"]}
                for kind, report in loaded[platform].items()
            }
            for platform in PLATFORMS
        },
        "comparisons": comparisons,
        "limitations": [
            "This analyzer compares existing JSON reports only; it does not inspect raw IPSW or kernel binaries.",
            "Architecture tuple overlap is not proof of CPU feature compatibility, ABI compatibility, kernel API compatibility, or bootability.",
            "Symbol-name overlap is not symbol binding, type, version, relocation, or semantic equivalence.",
            "Kernel Collection entry identifiers and kext bundle identifiers do not prove that an extension is loadable on another board.",
            "The analyzer does not decode chained fixups, exports tries, code signatures, entitlements, DeviceTree semantics, PMU registers, SEP, baseband, Cryptex, or restore dependencies.",
            "The AudioOS/iOS exact-version pairing policy is checked by Phoenix Three-Platform Compatibility Inventory, not inferred from these binary reports.",
            "No firmware is modified, decrypted, patched, signed, executed, or restored.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare A8 kernel donor, A13 userspace donor, and A9 target reports")
    for platform in PLATFORMS:
        for kind in EXPECTED_TOOLS:
            parser.add_argument(f"--{platform.replace('_', '-')}-{kind}", required=True, type=Path)
    parser.add_argument("--out", type=Path, default=Path("phoenix-kernel-donor-analysis.json"))
    args = parser.parse_args(argv)
    inputs = {
        platform: {
            kind: getattr(args, f"{platform}_{kind}")
            for kind in EXPECTED_TOOLS
        }
        for platform in PLATFORMS
    }
    try:
        result = analyze(inputs)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Platform reports analyzed:", len(PLATFORMS))
        print("Pairwise comparisons:", len(result["comparisons"]))
        print("Report written:", args.out)
        return 0
    except DonorAnalysisError as exc:
        print("phoenix-kernel-donor: error:", exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
