#!/usr/bin/env python3
"""Validate exact-build provenance for the Phoenix A8/A9/A13 research set.

Consumes three Phoenix IPSW Evidence Inspector JSON reports. Checks report
identity, IPSW hashes, BuildManifest version/build metadata, and exact AudioOS
vs iOS ProductVersion equality. It does not authenticate Apple signatures or
prove component compatibility.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROLES=("target_a9","donor_kernel_a8","donor_userspace_a13")
EXPECTED_TOOL="Phoenix IPSW Evidence Inspector"
HEX64=re.compile(r"^[0-9a-fA-F]{64}$")

class ProvenanceError(ValueError):
    pass

def load(path:Path,role:str):
    try:
        raw=path.read_bytes()
        obj=json.loads(raw.decode("utf-8"))
    except (OSError,UnicodeDecodeError,json.JSONDecodeError) as exc:
        raise ProvenanceError(f"{role}: cannot read report {path}: {exc}") from exc
    if not isinstance(obj,dict) or obj.get("tool")!=EXPECTED_TOOL:
        raise ProvenanceError(f"{role}: expected {EXPECTED_TOOL} JSON")
    ipsw=obj.get("ipsw")
    manifest=obj.get("build_manifest")
    kernel=obj.get("kernelcache")
    if not all(isinstance(x,dict) for x in (ipsw,manifest,kernel)):
        raise ProvenanceError(f"{role}: missing ipsw, build_manifest, or kernelcache object")
    digest=ipsw.get("sha256")
    if not isinstance(digest,str) or not HEX64.fullmatch(digest):
        raise ProvenanceError(f"{role}: invalid or missing IPSW SHA-256")
    version=manifest.get("product_version")
    build=manifest.get("product_build_version")
    if not isinstance(version,str) or not version.strip():
        raise ProvenanceError(f"{role}: missing BuildManifest ProductVersion")
    if not isinstance(build,str) or not build.strip():
        raise ProvenanceError(f"{role}: missing BuildManifest ProductBuildVersion")
    kernel_hash=kernel.get("sha256_uncompressed_member")
    if not isinstance(kernel_hash,str) or not HEX64.fullmatch(kernel_hash):
        raise ProvenanceError(f"{role}: invalid or missing kernelcache member SHA-256")
    return {"path":str(path),"report_sha256":hashlib.sha256(raw).hexdigest(),
            "ipsw_sha256":digest.lower(),"product_version":version,
            "product_build_version":build,"supported_product_types":manifest.get("supported_product_types",[]),
            "kernelcache_sha256":kernel_hash.lower(),"kernelcache_archive_path":kernel.get("archive_path"),
            "build_manifest_sha256":manifest.get("sha256")}

def validate(paths):
    reports={role:load(paths[role],role) for role in ROLES}
    a8=reports["donor_kernel_a8"]["product_version"]
    a13=reports["donor_userspace_a13"]["product_version"]
    donor_match=(a8==a13)
    missing_manifest_hash=[r for r,v in reports.items() if not isinstance(v["build_manifest_sha256"],str) or not HEX64.fullmatch(v["build_manifest_sha256"])]
    a9_products=reports["target_a9"]["supported_product_types"]
    a9_product_type_check=("iPhone8,4" in a9_products) if isinstance(a9_products,list) else False
    issues=[]
    if not donor_match: issues.append("AudioOS and iOS ProductVersion values differ; exact synchronized donor release policy is not satisfied.")
    if not a9_product_type_check: issues.append("A9 report does not list expected iPhone8,4 in supported_product_types; verify target IPSW identity.")
    if missing_manifest_hash: issues.append("BuildManifest SHA-256 is not supplied by one or more inspector reports; manifest-byte provenance remains incomplete.")
    return {
      "schema_version":1,"tool":"Phoenix Exact Build Provenance Validator",
      "status":"validated_release_identity" if donor_match and a9_product_type_check and not missing_manifest_hash else "incomplete_or_mismatch",
      "donor_release_policy":{"rule":"A8 AudioOS and A13 iOS ProductVersion must match exactly, including patch version.",
        "audioos_product_version":a8,"ios_product_version":a13,"exact_match":donor_match},
      "platforms":reports,
      "checks":{"all_ipsw_hashes_valid":True,"all_kernelcache_hashes_valid":True,
        "a9_expected_product_type_present":a9_product_type_check,
        "build_manifest_hash_available_for_all":not missing_manifest_hash,
        "build_manifest_hash_missing_roles":missing_manifest_hash},
      "issues":issues,
      "interpretation":[
        "A9 target ProductVersion and ProductBuildVersion are recorded independently; they need not match donor releases.",
        "AudioOS/iOS donor build numbers, ProductTypes, board identities, and IPSW hashes remain independent product-specific values.",
        "This validates report-level identity consistency and hash formatting, not Apple authenticity or correspondence between the JSON report and a currently available IPSW.",
        "A matched donor release is a provenance prerequisite only, not evidence of kernel, ABI, driver, userspace, boot, or hardware compatibility."
      ],
      "limitations":[
        "The validator hashes exact JSON report bytes but does not reopen or rehash the original IPSW files.",
        "Older inspector reports may lack a BuildManifest byte hash; the current inspector emits it, and missing values remain explicitly incomplete.",
        "No Apple signature verification, firmware modification, decryption, patching, signing, execution, or restore is performed."
      ]
    }

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target-a9",required=True,type=Path)
    p.add_argument("--donor-audioos-a8",required=True,type=Path)
    p.add_argument("--donor-ios-a13",required=True,type=Path)
    p.add_argument("--out",type=Path,default=Path("phoenix-exact-build-provenance.json"))
    a=p.parse_args(argv)
    try:
        result=validate({"target_a9":a.target_a9,"donor_kernel_a8":a.donor_audioos_a8,"donor_userspace_a13":a.donor_ios_a13})
        a.out.parent.mkdir(parents=True,exist_ok=True)
        a.out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        print("Status:",result["status"])
        print("Donor ProductVersion match:",result["donor_release_policy"]["exact_match"])
        print("Report written:",a.out)
        return 0 if result["status"]=="validated_release_identity" else 1
    except ProvenanceError as exc:
        print("phoenix-exact-build-provenance: error:",exc,file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
