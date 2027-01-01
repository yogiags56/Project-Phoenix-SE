#!/usr/bin/env python3
"""Extract a deliberately narrow XNU interface inventory from text exports.

Supported inputs:
  * xnu/bsd/kern/syscalls.master (number + declaration inside braces)
  * plain-text global symbol listings, one symbol per line or common nm output

No binary parsing, source download, structure-layout inference, or MIG ID inference.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

TOOL = "Phoenix XNU Source Interface Extractor"
ROLE_CHOICES = ("a9_target", "a8_kernel_donor", "a13_userspace_donor")

def read_text(path):
    try:
        raw = Path(path).read_bytes()
        return raw, raw.decode("utf-8", errors="replace")
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc

def parse_syscalls(text):
    rows, skipped = [], []
    # XNU syscall.master records begin with a decimal number and contain a
    # C declaration in braces. Keep only declarations whose function name is
    # explicit; do not guess from aliases or comments.
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        m = re.match(r"^(\d+)\s+.*?\{\s*([^{};]+?)\s*;\s*\}", stripped)
        if not m:
            if re.match(r"^\d+\s+", stripped):
                skipped.append({"line": lineno, "text": stripped[:240], "reason": "unrecognized syscall.master record"})
            continue
        number = int(m.group(1))
        declaration = m.group(2).strip()
        fn = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*\([^()]*\)\s*$", declaration)
        if not fn:
            skipped.append({"line": lineno, "text": stripped[:240], "reason": "cannot identify function declaration"})
            continue
        rows.append({"number": number, "name": fn.group(1), "source_line": lineno,
                     "declaration": declaration})
    # Do not silently collapse duplicate numbers or names.
    seen_numbers, seen_names = set(), set()
    unique = []
    for row in rows:
        number, name = row["number"], row["name"]
        if number in seen_numbers or name in seen_names:
            skipped.append({"line": row["source_line"], "text": row["declaration"],
                            "reason": "duplicate syscall number or function name"})
        else:
            seen_numbers.add(number)
            seen_names.add(name)
            unique.append(row)
    return unique, skipped

def parse_symbols(text):
    symbols, skipped = set(), []
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.endswith(":") and " " not in s:
            continue
        # Common nm form: address type symbol; also accept one-symbol-per-line.
        parts = s.split()
        candidate = parts[-1] if len(parts) >= 3 and len(parts[-2]) == 1 else (parts[0] if len(parts) == 1 else None)
        if candidate and re.fullmatch(r"_?[A-Za-z.$][A-Za-z0-9_.$]*", candidate):
            symbols.add(candidate)
        else:
            skipped.append({"line": lineno, "text": s[:240], "reason": "not a recognized symbol-list line"})
    return [{"name": x} for x in sorted(symbols)], skipped

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--role", required=True, choices=ROLE_CHOICES)
    p.add_argument("--artifact", required=True, help="human-readable source artifact identifier")
    p.add_argument("--syscalls-master", help="path to an XNU syscalls.master text file")
    p.add_argument("--kpi-symbols", help="path to a plain-text global symbol listing")
    p.add_argument("--output", required=True, help="output inventory JSON")
    args = p.parse_args()
    if not args.syscalls_master and not args.kpi_symbols:
        p.error("provide at least one of --syscalls-master or --kpi-symbols")
    source_files, syscalls, kpis, skipped = [], [], [], {"syscalls": [], "kpi_symbols": []}
    combined = hashlib.sha256()
    try:
        if args.syscalls_master:
            raw, txt = read_text(args.syscalls_master)
            digest = hashlib.sha256(raw).hexdigest()
            source_files.append({"kind": "syscalls.master", "path": args.syscalls_master, "sha256": digest})
            combined.update(b"syscalls.master\0" + bytes.fromhex(digest))
            syscalls, skipped["syscalls"] = parse_syscalls(txt)
        if args.kpi_symbols:
            raw, txt = read_text(args.kpi_symbols)
            digest = hashlib.sha256(raw).hexdigest()
            source_files.append({"kind": "global-symbol-list", "path": args.kpi_symbols, "sha256": digest})
            combined.update(b"global-symbol-list\0" + bytes.fromhex(digest))
            kpis, skipped["kpi_symbols"] = parse_symbols(txt)
        report = {
          "schema_version": 1, "tool": "Phoenix XNU Interface Inventory", "role": args.role,
          "source": {"artifact": args.artifact, "sha256": combined.hexdigest(),
                     "extractor": TOOL + " v1", "source_files": source_files,
                     "coverage": {"syscalls": "parsed from supplied syscalls.master" if args.syscalls_master else "not supplied",
                                  "kpi_symbols": "parsed from supplied global symbol text" if args.kpi_symbols else "not supplied",
                                  "mig_routines": "not extracted", "structures": "not extracted"}},
          "xnu": {"version": None, "build": None, "kernel_uuid": None},
          "syscalls": syscalls, "kpi_symbols": kpis, "mig_routines": [], "structures": [],
          "extractor_diagnostics": skipped,
          "limitations": [
            "Text-only extraction from explicitly supplied files; no firmware or kernel binary is opened.",
            "syscalls.master syntax variants not recognized by the conservative parser are listed as skipped.",
            "Symbol-list input must be a text export; symbol presence does not prove KPI export visibility, provider, version, or loadability.",
            "MIG routine IDs and structure layouts are not inferred; those collections remain empty.",
            "Empty collections mean not extracted or not present in supplied input, not proven absence."
          ]
        }
        Path(args.output).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr); return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
