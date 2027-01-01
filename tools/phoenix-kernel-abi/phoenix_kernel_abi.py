#!/usr/bin/env python3
"""Phoenix Kernel ABI Evidence Analyzer.

Correlates existing Phoenix Mach-O Analyzer JSON reports for the A8 kernel
research donor, A9 target, and A13 userspace research donor. This is static
evidence inventory, not an ABI compatibility verdict.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

N_STAB, N_TYPE, N_EXT, N_UNDF = 0xE0, 0x0E, 0x01, 0x00
N_ABS, N_SECT, N_INDR = 0x02, 0x0E, 0x0A
EXPECTED_TOOL = "Phoenix Mach-O Analyzer"
PLATFORMS = ("target_a9", "donor_kernel_a8", "donor_userspace_a13")


class ABIReportError(ValueError):
    pass


def load_report(path: Path, label: str) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        obj = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ABIReportError(f"{label}: cannot read {path}: {exc}") from exc
    if not isinstance(obj, dict) or obj.get("tool") != EXPECTED_TOOL:
        raise ABIReportError(f"{label}: expected {EXPECTED_TOOL} JSON")
    slices = obj.get("slices")
    if not isinstance(slices, list) or not slices:
        raise ABIReportError(f"{label}: report has no Mach-O slices")
    indexed = {}
    for item in slices:
        if not isinstance(item, dict) or not isinstance(item.get("architecture"), dict):
            raise ABIReportError(f"{label}: malformed architecture slice")
        arch = item["architecture"]
        cpu, subtype = arch.get("cpu_type"), arch.get("cpu_subtype")
        if not isinstance(cpu, int) or isinstance(cpu, bool) or not isinstance(subtype, int) or isinstance(subtype, bool):
            raise ABIReportError(f"{label}: missing CPU type/subtype")
        key = (cpu, subtype)
        if key in indexed:
            raise ABIReportError(f"{label}: duplicate architecture tuple {key}")
        macho = item.get("macho")
        if not isinstance(macho, dict):
            raise ABIReportError(f"{label}: missing Mach-O payload")
        indexed[key] = {"architecture": arch, "macho": macho}
    return {"path": str(path), "report_sha256": hashlib.sha256(raw).hexdigest(),
            "binary_sha256": obj.get("file_sha256"), "binary_type": obj.get("binary_type"),
            "slices": indexed}


def symbol_inventory(macho: dict[str, Any]) -> tuple[set[str], set[str], int]:
    symbols = macho.get("symbols", [])
    if not isinstance(symbols, list):
        raise ABIReportError("Mach-O symbols field must be an array")
    defined, undefined = set(), set()
    malformed = 0
    for item in symbols:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            malformed += 1
            continue
        ntype = item.get("type")
        if not isinstance(ntype, int) or isinstance(ntype, bool) or ntype & N_STAB:
            continue
        kind = ntype & N_TYPE
        if kind in (N_ABS, N_SECT, N_INDR):
            defined.add(item["name"])
        elif kind == N_UNDF:
            undefined.add(item["name"])
    return defined, undefined, malformed


def command_inventory(macho: dict[str, Any]) -> dict[str, Any]:
    commands = macho.get("commands", [])
    if not isinstance(commands, list):
        raise ABIReportError("Mach-O commands field must be an array")
    names = []
    platforms = []
    dylibs = []
    for command in commands:
        if not isinstance(command, dict):
            continue
        name = command.get("name")
        if isinstance(name, str):
            names.append(name)
        build = command.get("build_version")
        if isinstance(build, dict):
            platforms.append({k: build.get(k) for k in ("platform", "min_os", "sdk")})
        dylib = command.get("dylib")
        if isinstance(dylib, dict) and isinstance(dylib.get("name"), str):
            dylibs.append(dylib["name"])
    return {"names": set(names), "platforms": platforms, "dylibs": set(dylibs)}


def layout_inventory(macho: dict[str, Any]) -> tuple[set[str], set[tuple[str, str]]]:
    segments = macho.get("segments", [])
    if not isinstance(segments, list):
        raise ABIReportError("Mach-O segments field must be an array")
    segment_names, section_names = set(), set()
    for segment in segments:
        if not isinstance(segment, dict):
            continue
        name = segment.get("name")
        if isinstance(name, str):
            segment_names.add(name)
        sections = segment.get("sections", [])
        if isinstance(sections, list):
            for section in sections:
                if isinstance(section, dict) and isinstance(section.get("segment"), str) and isinstance(section.get("section"), str):
                    section_names.add((section["segment"], section["section"]))
    return segment_names, section_names


def compare_slice(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    lm, rm = left["macho"], right["macho"]
    ld, lu, lbad = symbol_inventory(lm)
    rd, ru, rbad = symbol_inventory(rm)
    lc, rc = command_inventory(lm), command_inventory(rm)
    ls, lsec = layout_inventory(lm)
    rs, rsec = layout_inventory(rm)
    # Undefined references in one image whose names are defined in the other.
    left_refs_right_defs = lu & rd
    right_refs_left_defs = ru & ld
    return {
        "architecture": left["architecture"],
        "file_type": {"left": lm.get("file_type"), "right": rm.get("file_type"),
                      "equal": lm.get("file_type") == rm.get("file_type")},
        "load_commands": {
            "left": sorted(lc["names"]), "right": sorted(rc["names"]),
            "shared": sorted(lc["names"] & rc["names"]),
            "left_only": sorted(lc["names"] - rc["names"]),
            "right_only": sorted(rc["names"] - lc["names"]),
        },
        "build_platform_metadata": {"left": lc["platforms"], "right": rc["platforms"],
                                    "exact_metadata_equal": bool(lc["platforms"] and rc["platforms"] and lc["platforms"] == rc["platforms"])},
        "dylib_load_names": {"left": sorted(lc["dylibs"]), "right": sorted(rc["dylibs"]),
                             "shared": sorted(lc["dylibs"] & rc["dylibs"])},
        "segment_layout": {"left_names": sorted(ls), "right_names": sorted(rs),
                           "shared_names": sorted(ls & rs), "left_only": sorted(ls-rs), "right_only": sorted(rs-ls)},
        "section_layout": {"left_count": len(lsec), "right_count": len(rsec),
                           "shared_count": len(lsec & rsec),
                           "left_only": [list(x) for x in sorted(lsec-rsec)],
                           "right_only": [list(x) for x in sorted(rsec-lsec)]},
        "symbol_evidence": {
            "left_defined_count": len(ld), "right_defined_count": len(rd),
            "left_undefined_count": len(lu), "right_undefined_count": len(ru),
            "shared_defined_names": sorted(ld & rd),
            "left_undefined_resolved_by_right_name_overlap": sorted(left_refs_right_defs),
            "right_undefined_resolved_by_left_name_overlap": sorted(right_refs_left_defs),
            "left_undefined_unmatched_by_right": sorted(lu-rd),
            "right_undefined_unmatched_by_left": sorted(ru-ld),
            "malformed_symbol_records": {"left": lbad, "right": rbad},
        },
        "interpretation": "These are structural and name-based observations only; no ABI compatibility conclusion is inferred.",
    }


def analyze(inputs: dict[str, Path]) -> dict[str, Any]:
    reports = {role: load_report(inputs[role], role) for role in PLATFORMS}
    pairs = [
        ("donor_kernel_a8", "target_a9"),
        ("donor_kernel_a8", "donor_userspace_a13"),
        ("donor_userspace_a13", "target_a9"),
    ]
    comparisons = []
    for left_role, right_role in pairs:
        left, right = reports[left_role], reports[right_role]
        shared = sorted(set(left["slices"]) & set(right["slices"]))
        rows = [compare_slice(left["slices"][key], right["slices"][key]) for key in shared]
        comparisons.append({
            "left": left_role, "right": right_role,
            "architecture_summary": {
                "left": [{"cpu_type": c, "cpu_subtype": s} for c, s in sorted(left["slices"])],
                "right": [{"cpu_type": c, "cpu_subtype": s} for c, s in sorted(right["slices"])],
                "shared": [{"cpu_type": c, "cpu_subtype": s} for c, s in shared],
                "left_only": [{"cpu_type": c, "cpu_subtype": s} for c, s in sorted(set(left["slices"])-set(right["slices"]))],
                "right_only": [{"cpu_type": c, "cpu_subtype": s} for c, s in sorted(set(right["slices"])-set(left["slices"]))],
            },
            "slice_comparisons": rows,
        })
    return {
        "schema_version": 1,
        "tool": "Phoenix Kernel ABI Evidence Analyzer",
        "status": "evidence_inventory_only",
        "platforms": {
            role: {"report_path": reports[role]["path"], "report_sha256": reports[role]["report_sha256"],
                   "binary_sha256": reports[role]["binary_sha256"], "binary_type": reports[role]["binary_type"]}
            for role in PLATFORMS
        },
        "pairwise_comparisons": comparisons,
        "limitations": [
            "This tool consumes Phoenix Mach-O Analyzer JSON reports; it does not inspect raw binaries.",
            "Mach-O load-command, segment, section, symbol-name, and build-platform overlap do not establish kernel ABI compatibility.",
            "Symbol-name overlap does not validate calling conventions, symbol versions, type information, structure layouts, ownership, or runtime provider availability.",
            "No syscall table, XNU KPI, kernel structure layout, vtable, C++ ABI, MIG interface, kext personality, relocation, chained fixup, or code-signature validation is performed.",
            "The reports may be stripped or incomplete; missing symbols are not proof that an interface does not exist.",
            "The three pairings are evidence comparisons, not a recommendation to combine components from those products.",
            "No firmware is modified, decrypted, patched, signed, executed, or restored.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for role in PLATFORMS:
        parser.add_argument("--" + role.replace("_", "-"), required=True, type=Path,
                            help=f"Phoenix Mach-O Analyzer JSON for {role}")
    parser.add_argument("--out", type=Path, default=Path("phoenix-kernel-abi-evidence.json"))
    args = parser.parse_args(argv)
    inputs = {role: getattr(args, role) for role in PLATFORMS}
    try:
        result = analyze(inputs)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Pairwise comparisons:", len(result["pairwise_comparisons"]))
        print("Status:", result["status"])
        print("Report written:", args.out)
        return 0
    except (OSError, ABIReportError) as exc:
        print("phoenix-kernel-abi: error:", exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
