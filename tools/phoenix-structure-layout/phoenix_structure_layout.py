#!/usr/bin/env python3
"""Extract record size/alignment/field-offset evidence from Clang layout dumps.

Input must be text produced by Clang's -fdump-record-layouts family. This is
not a source parser and does not infer layouts from C declarations.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROLES = ("a9_target", "a8_kernel_donor", "a13_userspace_donor")
TOOL = "Phoenix Kernel Structure Layout Extractor"

HEADER = re.compile(r"^\s*\d+\s*\|\s*(struct|class|union)\s+(.+?)\s*$")
FIELD = re.compile(r"^\s*(\d+)(?::(\d+)-(\d+))?\s*\|\s+(.+?)\s*$")
SUMMARY = re.compile(r"\[sizeof=(\d+),\s*align=(\d+)")
def parse_layouts(text):
    records, diagnostics = [], []
    current = None
    for lineno, line in enumerate(text.splitlines(), 1):
        header = HEADER.match(line)
        if header:
            if current:
                diagnostics.append({"line": current["source_line"], "reason": "record missing sizeof/align summary", "name": current["name"]})
            current = {"kind": header.group(1), "name": header.group(2).strip(),
                       "fields": [], "source_line": lineno}
            continue
        if current is None:
            continue
        summary = SUMMARY.search(line)
        if summary:
            current["size"] = int(summary.group(1))
            current["alignment"] = int(summary.group(2))
            records.append(current)
            current = None
            continue
        field = FIELD.match(line)
        if field:
            # Clang emits nested/base-class layout rows too. Keep the exact
            # textual declaration and byte/bit offset without guessing types.
            row = {"offset_bytes": int(field.group(1)), "declaration": field.group(4).strip()}
            if field.group(2) is not None:
                row["bit_offset_start"] = int(field.group(2))
                row["bit_offset_end"] = int(field.group(3))
            current["fields"].append(row)
    if current:
        diagnostics.append({"line": current["source_line"], "reason": "record missing sizeof/align summary", "name": current["name"]})
    # Duplicate record names are ambiguous across translation units / namespaces.
    seen, unique = set(), []
    for row in records:
        key = (row["kind"], row["name"])
        if key in seen:
            diagnostics.append({"line": row["source_line"], "reason": "duplicate record identity", "name": row["name"]})
        else:
            seen.add(key)
            unique.append(row)
    return unique, diagnostics

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--role", required=True, choices=ROLES)
    p.add_argument("--artifact", required=True, help="human-readable source artifact identifier")
    p.add_argument("--layout-dump", required=True, help="Clang record-layout dump text")
    p.add_argument("--output", required=True)
    args = p.parse_args()
    try:
        raw = Path(args.layout_dump).read_bytes()
        text = raw.decode("utf-8", errors="replace")
        records, diagnostics = parse_layouts(text)
        digest = hashlib.sha256(raw).hexdigest()
        structures = [{"name": r["kind"] + " " + r["name"], "size": r["size"],
                       "alignment": r["alignment"], "fields": r["fields"],
                       "source_line": r["source_line"]} for r in records]
        report = {
          "schema_version": 1, "tool": "Phoenix XNU Interface Inventory", "role": args.role,
          "source": {"artifact": args.artifact, "sha256": digest,
                     "extractor": TOOL + " v1",
                     "source_files": [{"kind": "clang-record-layout-dump", "path": args.layout_dump, "sha256": digest}],
                     "coverage": {"syscalls": "not extracted", "kpi_symbols": "not extracted",
                                  "mig_routines": "not extracted", "structures": "parsed from supplied Clang record-layout dump"}},
          "xnu": {"version": None, "build": None, "kernel_uuid": None},
          "syscalls": [], "kpi_symbols": [], "mig_routines": [], "structures": structures,
          "extractor_diagnostics": diagnostics,
          "limitations": [
            "Layouts reflect the exact compiler, target triple, flags, headers, macros, and preprocessing used to create the supplied dump.",
            "This tool does not compile source or verify that the dump corresponds to a particular firmware/kernel build.",
            "Nested record and base-class rows may appear as field declarations; no semantic type graph is reconstructed.",
            "Flexible arrays, conditional fields, packing attributes, bitfields, and compiler-specific output need manual review.",
            "Matching size and offsets do not prove semantic or ABI compatibility."
          ]
        }
        Path(args.output).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
