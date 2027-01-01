#!/usr/bin/env python3
"""Compare Phoenix component payload fingerprint reports without inferring compatibility."""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path

EXPECTED_TOOL = "Phoenix Component Payload Fingerprinter"
ROLES = ("A8", "A9", "A13")

class CompareError(ValueError):
    pass

def load_report(path: Path, role: str):
    try:
        raw = path.read_bytes()
        report = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CompareError(f"{role}: cannot read JSON report {path}: {exc}") from exc
    if not isinstance(report, dict) or report.get("tool") != EXPECTED_TOOL:
        raise CompareError(f"{role}: expected a {EXPECTED_TOOL} JSON report")
    source = report.get("source")
    identity = report.get("build_identity")
    components = report.get("components")
    if not isinstance(source, dict) or not isinstance(identity, dict) or not isinstance(components, list):
        raise CompareError(f"{role}: report is missing source, build_identity, or components")
    for field in ("ipsw_sha256", "product_version", "product_build_version"):
        if not isinstance(source.get(field), str) or not source[field]:
            raise CompareError(f"{role}: source.{field} is missing")
    if not isinstance(identity.get("index"), int):
        raise CompareError(f"{role}: build_identity.index is missing")
    indexed = {}
    for item in components:
        if not isinstance(item, dict) or not isinstance(item.get("component"), str):
            continue
        name = item["component"]
        if name in indexed:
            raise CompareError(f"{role}: duplicate component key {name!r}")
        indexed[name] = item
    return report, hashlib.sha256(raw).hexdigest(), indexed

def compare_pair(left_role, left, right_role, right):
    lreport, lhash, lc = left
    rreport, rhash, rc = right
    names = sorted(set(lc) | set(rc))
    rows = []
    counts = {"identical_raw_member_bytes": 0, "different_raw_member_bytes": 0,
              "not_comparable": 0, "only_left": 0, "only_right": 0}
    for name in names:
        a, b = lc.get(name), rc.get(name)
        if a is None:
            status = "only_right"; counts[status] += 1
        elif b is None:
            status = "only_left"; counts[status] += 1
        elif a.get("status") != "fingerprinted" or b.get("status") != "fingerprinted":
            status = "not_comparable"; counts[status] += 1
        elif (isinstance(a.get("sha256_zip_reader_bytes"), str)
              and isinstance(b.get("sha256_zip_reader_bytes"), str)
              and isinstance(a.get("uncompressed_size_bytes"), int)
              and isinstance(b.get("uncompressed_size_bytes"), int)):
            same = (a["sha256_zip_reader_bytes"] == b["sha256_zip_reader_bytes"]
                    and a["uncompressed_size_bytes"] == b["uncompressed_size_bytes"])
            status = "identical_raw_member_bytes" if same else "different_raw_member_bytes"
            counts[status] += 1
        else:
            status = "not_comparable"; counts[status] += 1
        rows.append({
            "component": name, "status": status,
            "left_sha256_zip_reader_bytes": a.get("sha256_zip_reader_bytes") if a else None,
            "right_sha256_zip_reader_bytes": b.get("sha256_zip_reader_bytes") if b else None,
            "left_uncompressed_size_bytes": a.get("uncompressed_size_bytes") if a else None,
            "right_uncompressed_size_bytes": b.get("uncompressed_size_bytes") if b else None,
            "left_source_status": a.get("status") if a else "absent",
            "right_source_status": b.get("status") if b else "absent"
        })
    return {
        "pair": f"{left_role}_vs_{right_role}",
        "left": {"role": left_role, "ipsw_sha256": lreport["source"]["ipsw_sha256"],
                 "product_version": lreport["source"]["product_version"],
                 "product_build_version": lreport["source"]["product_build_version"],
                 "build_identity_index": lreport["build_identity"]["index"],
                 "report_sha256": lhash},
        "right": {"role": right_role, "ipsw_sha256": rreport["source"]["ipsw_sha256"],
                  "product_version": rreport["source"]["product_version"],
                  "product_build_version": rreport["source"]["product_build_version"],
                  "build_identity_index": rreport["build_identity"]["index"],
                  "report_sha256": rhash},
        "summary": counts, "components": rows
    }

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ROLES:
        parser.add_argument("--" + role.lower(), required=True, type=Path,
                            help=f"Phoenix Component Payload Fingerprinter report for {role}")
    parser.add_argument("--out", type=Path, default=Path("phoenix-component-fingerprint-comparison.json"))
    args = parser.parse_args(argv)
    try:
        reports = {role: load_report(getattr(args, role.lower()), role) for role in ROLES}
        pairs = [compare_pair("A8", reports["A8"], "A9", reports["A9"]),
                 compare_pair("A8", reports["A8"], "A13", reports["A13"]),
                 compare_pair("A13", reports["A13"], "A9", reports["A9"])]
        donor_versions_match = (reports["A8"][0]["source"]["product_version"] ==
                                reports["A13"][0]["source"]["product_version"])
        result = {
            "schema_version": 1,
            "tool": "Phoenix Component Payload Fingerprint Comparator",
            "status": "raw_payload_comparison_only",
            "donor_release_pair": {
                "a8_audioos_product_version": reports["A8"][0]["source"]["product_version"],
                "a13_ios_product_version": reports["A13"][0]["source"]["product_version"],
                "exact_product_version_match": donor_versions_match,
                "policy": "A8 AudioOS and A13 iOS donor ProductVersion values must match exactly, including patch version."
            },
            "pairs": pairs,
            "interpretation": [
                "Only identical component keys with successful fingerprints are compared.",
                "Equality is based on SHA-256 and uncompressed byte size from the same ZIP-reader byte domain.",
                "A8/A13 donor ProductVersion equality is reported separately and does not imply equal build numbers or component compatibility.",
                "Different hashes establish different raw member bytes, not semantic incompatibility.",
                "Identical hashes establish raw byte identity only, not ABI compatibility, signature validity, loadability, or runtime suitability.",
                "BuildIdentity indices are recorded independently; they are not assumed to correspond across platforms."
            ],
            "limitations": [
                "No IPSW is reopened; report provenance is represented by the recorded IPSW and report hashes.",
                "No IMG4 decoding, decryption, decompression beyond ZIP-reader handling in the upstream fingerprinter, patching, signing, execution, or restore is performed.",
                "Encrypted or wrapped component payloads may remain opaque.",
                "The tool does not issue a compatibility, bootability, or go/no-go verdict."
            ]
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("Pairs compared:", len(pairs))
        for pair in pairs:
            print(pair["pair"] + ":", pair["summary"])
        print("A8/A13 exact ProductVersion match:", donor_versions_match)
        print("Report written:", args.out)
        return 0
    except (CompareError, OSError) as exc:
        print("phoenix-component-fingerprint-comparator: error:", exc, file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
