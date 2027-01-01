#!/usr/bin/env python3
"""Phoenix ARM64 Kernel Feature Analyzer.

Scans researcher-supplied textual AArch64 disassembly and compares recognized
instruction-family requirements with an explicit, evidence-backed CPU profile.
It is conservative: this is not a complete decoder and never infers hardware
support from a chip name alone.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

LINE = re.compile(r"^\s*(?:0x)?([0-9a-fA-F]+):\s*(.*?)\s*$")
MNEMONIC = re.compile(r"^[A-Za-z][A-Za-z0-9_.]*")
FEATURE_RULES: list[tuple[str, str, str]] = [
    ("sve", "SVE", "Scalable Vector Extension instruction family"),
    ("sve2", "SVE2", "Scalable Vector Extension 2 instruction family"),
    ("smstart", "SME", "Scalable Matrix Extension streaming-mode instruction"),
    ("smstop", "SME", "Scalable Matrix Extension streaming-mode instruction"),
    ("smopa", "SME", "Scalable Matrix Extension outer-product instruction"),
    ("umopa", "SME", "Scalable Matrix Extension outer-product instruction"),
    ("fmopa", "SME", "Scalable Matrix Extension outer-product instruction"),
    ("bti", "BTI", "Branch Target Identification"),
    ("pac", "PAuth", "Pointer Authentication"),
    ("aut", "PAuth", "Pointer Authentication"),
    ("xpac", "PAuth", "Pointer Authentication"),
    ("braa", "PAuth", "Authenticated branch"),
    ("brab", "PAuth", "Authenticated branch"),
    ("blraa", "PAuth", "Authenticated branch with link"),
    ("blrab", "PAuth", "Authenticated branch with link"),
    ("retaa", "PAuth", "Authenticated return"),
    ("retab", "PAuth", "Authenticated return"),
    ("cas", "LSE", "Large System Extensions atomic compare-and-swap"),
    ("casa", "LSE", "Large System Extensions atomic compare-and-swap"),
    ("casl", "LSE", "Large System Extensions atomic compare-and-swap"),
    ("casal", "LSE", "Large System Extensions atomic compare-and-swap"),
    ("swp", "LSE", "Large System Extensions atomic swap"),
    ("ldadd", "LSE", "Large System Extensions atomic add"),
    ("ldclr", "LSE", "Large System Extensions atomic clear"),
    ("ldeor", "LSE", "Large System Extensions atomic exclusive-or"),
    ("ldset", "LSE", "Large System Extensions atomic set"),
    ("ldsmax", "LSE", "Large System Extensions signed maximum"),
    ("ldsmin", "LSE", "Large System Extensions signed minimum"),
    ("ldumax", "LSE", "Large System Extensions unsigned maximum"),
    ("ldumin", "LSE", "Large System Extensions unsigned minimum"),
    ("crc32", "CRC32", "CRC32 instruction extension"),
    ("aes", "AES", "Cryptographic AES instruction extension"),
    ("sha1", "SHA1", "Cryptographic SHA-1 instruction extension"),
    ("sha256", "SHA256", "Cryptographic SHA-256 instruction extension"),
    ("sha512", "SHA512", "Cryptographic SHA-512 instruction extension"),
    ("sm3", "SM3", "SM3 cryptographic instruction extension"),
    ("sm4", "SM4", "SM4 cryptographic instruction extension"),
    ("rprfm", "PRFM", "Prefetch-related instruction; feature requirement not inferred"),
]
FEATURE_RULES.sort(key=lambda row: len(row[0]), reverse=True)


def parse_disassembly_line(line: str) -> tuple[int, str] | None:
    match = LINE.match(line)
    if not match:
        return None
    address = int(match.group(1), 16)
    rest = match.group(2).strip()
    if not rest:
        return None
    # llvm-objdump commonly prints a raw 32-bit word before the mnemonic.
    first, _, tail = rest.partition(" ")
    if re.fullmatch(r"[0-9a-fA-F]{8}", first) and tail.strip():
        rest = tail.strip()
    mnemonic_match = MNEMONIC.match(rest)
    if not mnemonic_match:
        return None
    return address, mnemonic_match.group(0).lower()


def required_feature(mnemonic: str) -> tuple[str, str] | None:
    for prefix, feature, description in FEATURE_RULES:
        if mnemonic == prefix or mnemonic.startswith(prefix):
            if prefix == "rprfm":
                return None
            return feature, description
    return None


def load_profile(path: Path) -> dict[str, Any]:
    try:
        profile = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read CPU profile {path}: {exc}") from exc
    if not isinstance(profile, dict) or profile.get("schema_version") != 1:
        raise ValueError("CPU profile must be a schema_version 1 object")
    features = profile.get("features")
    if not isinstance(features, dict):
        raise ValueError("CPU profile must contain a features object")
    for name, state in features.items():
        if state not in ("supported", "unsupported", "unknown"):
            raise ValueError(f"feature {name!r} must be supported, unsupported, or unknown")
    return profile


def analyze(disassembly_path: Path, profile_path: Path, label: str) -> dict[str, Any]:
    raw = disassembly_path.read_bytes()
    try:
        source = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("disassembly input must be UTF-8 text") from exc
    profile = load_profile(profile_path)
    features = profile["features"]
    instructions = []
    unclassified = []
    counts: dict[str, int] = {}
    seen_addresses: set[int] = set()
    for line_number, line in enumerate(source.splitlines(), 1):
        parsed = parse_disassembly_line(line)
        if parsed is None:
            continue
        address, mnemonic = parsed
        if address in seen_addresses:
            raise ValueError(f"duplicate instruction address 0x{address:x} at line {line_number}")
        seen_addresses.add(address)
        requirement = required_feature(mnemonic)
        if requirement is None:
            unclassified.append({"address": f"0x{address:x}", "line": line_number, "mnemonic": mnemonic})
            continue
        feature, description = requirement
        state = features.get(feature, "unknown")
        counts[feature] = counts.get(feature, 0) + 1
        instructions.append({
            "address": f"0x{address:x}",
            "line": line_number,
            "mnemonic": mnemonic,
            "required_feature": feature,
            "profile_state": state,
            "assessment": {
                "supported": "no_flag_from_declared_profile",
                "unsupported": "potential_hard_blocker",
                "unknown": "requires_evidence",
            }[state],
            "description": description,
        })
    blockers = [item for item in instructions if item["profile_state"] == "unsupported"]
    unknown = [item for item in instructions if item["profile_state"] == "unknown"]
    return {
        "schema_version": 1,
        "tool": "Phoenix ARM64 Kernel Feature Analyzer",
        "label": label,
        "inputs": {
            "disassembly": str(disassembly_path),
            "disassembly_sha256": hashlib.sha256(raw).hexdigest(),
            "cpu_profile": str(profile_path),
            "cpu_profile_sha256": hashlib.sha256(profile_path.read_bytes()).hexdigest(),
        },
        "profile_identity": profile.get("identity", {}),
        "summary": {
            "recognized_feature_instruction_count": len(instructions),
            "unclassified_instruction_count": len(unclassified),
            "feature_instruction_counts": dict(sorted(counts.items())),
            "potential_blocker_count": len(blockers),
            "requires_evidence_count": len(unknown),
            "unique_features_observed": sorted(counts),
        },
        "potential_blockers": blockers,
        "requires_evidence": unknown,
        "recognized_instructions": instructions,
        "unclassified_instructions": unclassified,
        "limitations": [
            "This tool scans textual disassembly; it does not disassemble binary firmware.",
            "The mnemonic recognizer is intentionally incomplete. Unclassified instructions are not evidence that an instruction is baseline-compatible.",
            "Feature states are supplied by the researcher and must be backed by exact target CPU documentation or validated hardware evidence.",
            "A feature marked unsupported identifies a potential blocker only if the instruction is reachable on the target execution path.",
            "The tool does not perform control-flow reachability, function-boundary analysis, runtime feature probing, or emulation.",
            "It does not infer A9 capabilities from the product name or SoC label.",
            "No firmware is modified, patched, signed, executed, or restored.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("disassembly", type=Path, help="UTF-8 textual AArch64 disassembly")
    parser.add_argument("--cpu-profile", required=True, type=Path, help="evidence-backed JSON feature profile")
    parser.add_argument("--label", default="kernel-candidate")
    parser.add_argument("--out", type=Path, default=Path("phoenix-arm64-feature-report.json"))
    args = parser.parse_args(argv)
    try:
        report = analyze(args.disassembly, args.cpu_profile, args.label)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Recognized feature instructions:", report["summary"]["recognized_feature_instruction_count"])
        print("Potential blockers:", report["summary"]["potential_blocker_count"])
        print("Requires evidence:", report["summary"]["requires_evidence_count"])
        print("Report written:", args.out)
        return 0
    except (OSError, ValueError) as exc:
        print("phoenix-arm64-feature: error:", exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
