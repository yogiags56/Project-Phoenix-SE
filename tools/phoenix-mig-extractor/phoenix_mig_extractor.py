#!/usr/bin/env python3
"""Extract candidate MIG subsystem/routine identities from supplied .defs text.

Routine IDs are computed from the subsystem base and declaration slot order,
including explicit skip statements. The output labels these IDs as candidates:
only a MIG compiler-generated header/table can confirm the final mapping.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROLE_CHOICES = ("a9_target", "a8_kernel_donor", "a13_userspace_donor")
TOOL_NAME = "Phoenix MIG Definition Extractor"

def load_text(path):
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    return raw, raw.decode("utf-8", errors="replace")

def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)

def parse_defs(text):
    clean = strip_comments(text)
    subs = list(re.finditer(r"\bsubsystem\s+([A-Za-z_][A-Za-z0-9_]*)\s+(\d+)\s*;", clean))
    if not subs:
        raise ValueError("no recognizable 'subsystem NAME BASE;' declaration found")
    if len(subs) != 1:
        raise ValueError("multiple subsystem declarations found; split input into one .defs file per subsystem")
    subsystem, base = subs[0].group(1), int(subs[0].group(2))
    body = clean[subs[0].end():]
    token = re.compile(r"\b(skip|routine|simpleroutine|procedure|function)\b\s*([A-Za-z_][A-Za-z0-9_]*)?\s*(?=\(|;)")
    routines, diagnostics, slot = [], [], 0
    for match in token.finditer(body):
        kind, name = match.group(1), match.group(2)
        if kind == "skip":
            slot += 1
            continue
        if not name:
            diagnostics.append({"offset": match.start(), "reason": "routine declaration has no recognized name"})
            slot += 1
            continue
        # The MIG declaration slot is a candidate ID, not compiler-confirmed.
        routines.append({"subsystem": subsystem, "routine_id": base + slot,
                         "name": name, "declaration_kind": kind,
                         "id_status": "candidate_from_defs_order"})
        slot += 1
    if not routines:
        diagnostics.append({"offset": 0, "reason": "no routine declarations recognized"})
    return subsystem, base, routines, diagnostics, slot

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--role", required=True, choices=ROLE_CHOICES)
    p.add_argument("--artifact", required=True, help="human-readable source artifact identifier")
    p.add_argument("--defs", required=True, help="path to one MIG .defs text file")
    p.add_argument("--output", required=True)
    args = p.parse_args()
    try:
        raw, text = load_text(args.defs)
        subsystem, base, routines, diagnostics, slots = parse_defs(text)
        digest = hashlib.sha256(raw).hexdigest()
        report = {
          "schema_version": 1, "tool": "Phoenix XNU Interface Inventory", "role": args.role,
          "source": {"artifact": args.artifact, "sha256": digest,
                     "extractor": TOOL_NAME + " v1",
                     "source_files": [{"kind": "mig-defs", "path": args.defs, "sha256": digest}],
                     "coverage": {"syscalls": "not extracted", "kpi_symbols": "not extracted",
                                  "mig_routines": "parsed from supplied MIG .defs; routine IDs are candidates",
                                  "structures": "not extracted"}},
          "xnu": {"version": None, "build": None, "kernel_uuid": None},
          "syscalls": [], "kpi_symbols": [], "mig_routines": routines, "structures": [],
          "mig_metadata": {"subsystem": subsystem, "base_id": base,
                           "declaration_slots_counted": slots,
                           "id_confirmation": "requires compiler-generated MIG header or dispatch table"},
          "extractor_diagnostics": diagnostics,
          "limitations": [
            "Only one subsystem declaration per input file is supported.",
            "Candidate routine IDs are computed from recognized declaration order and explicit skip slots; compiler output must confirm them.",
            "Conditional preprocessing, included definitions, macro expansion, and compiler-specific grammar are not evaluated.",
            "This tool does not inspect kernel binaries, Mach-O, dispatch tables, or runtime MIG behavior.",
            "An empty routine list does not prove that a subsystem has no routines."
          ]
        }
        Path(args.output).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
