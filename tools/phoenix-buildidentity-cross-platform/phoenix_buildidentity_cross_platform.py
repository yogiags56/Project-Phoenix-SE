#!/usr/bin/env python3
"""Compare BuildIdentity metadata and component-name inventories across A8/A9/A13.

This is a descriptive cross-product comparison. It does not pair identities as
equivalent, validate component payloads, or infer restore/kernel compatibility.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path

EXPECTED_TOOL="Phoenix IPSW Evidence Inspector"
ROLES=("target_a9","donor_kernel_a8","donor_userspace_a13")

class CompareError(ValueError):
    pass

def load(path:Path,role:str):
    try:
        raw=path.read_bytes()
        report=json.loads(raw.decode("utf-8"))
    except (OSError,UnicodeDecodeError,json.JSONDecodeError) as exc:
        raise CompareError(f"{role}: cannot read {path}: {exc}") from exc
    if not isinstance(report,dict) or report.get("tool")!=EXPECTED_TOOL:
        raise CompareError(f"{role}: expected {EXPECTED_TOOL} JSON")
    manifest=report.get("build_manifest")
    if not isinstance(manifest,dict) or not isinstance(manifest.get("build_identities"),list):
        raise CompareError(f"{role}: missing BuildIdentity inventory; use enhanced Phoenix IPSW Inspector")
    identities=[]
    for pos,item in enumerate(manifest["build_identities"]):
        if not isinstance(item,dict):
            raise CompareError(f"{role}: BuildIdentity entry {pos} is malformed")
        components=item.get("component_names",[])
        if not isinstance(components,list):
            components=[]
        identities.append({
          "index":item.get("index",pos),
          "variant":item.get("variant"),
          "device_class":item.get("device_class"),
          "board_config":item.get("board_config"),
          "restore_behavior":item.get("restore_behavior"),
          "component_names":sorted(set(x for x in components if isinstance(x,str)))
        })
    return {"path":str(path),"report_sha256":hashlib.sha256(raw).hexdigest(),
            "ipsw_sha256":report.get("ipsw",{}).get("sha256"),
            "product_version":manifest.get("product_version"),
            "product_build_version":manifest.get("product_build_version"),
            "supported_product_types":manifest.get("supported_product_types",[]),
            "build_manifest_sha256":manifest.get("sha256"),"identities":identities}

def pairwise(left,right):
    rows=[]
    for a in left["identities"]:
        for b in right["identities"]:
            ac,bc=set(a["component_names"]),set(b["component_names"])
            rows.append({
              "left_identity_index":a["index"],"right_identity_index":b["index"],
              "metadata": {
                "variant_equal":a["variant"]==b["variant"],
                "device_class_equal":a["device_class"]==b["device_class"],
                "board_config_equal":a["board_config"]==b["board_config"],
                "restore_behavior_equal":a["restore_behavior"]==b["restore_behavior"]
              },
              "component_names":{"shared":sorted(ac&bc),"left_only":sorted(ac-bc),
                                 "right_only":sorted(bc-ac),
                                 "left_count":len(ac),"right_count":len(bc)}
            })
    return {"left_identity_count":len(left["identities"]),
            "right_identity_count":len(right["identities"]),
            "pair_count":len(rows),"comparisons":rows}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target-a9",required=True,type=Path)
    p.add_argument("--donor-audioos-a8",required=True,type=Path)
    p.add_argument("--donor-ios-a13",required=True,type=Path)
    p.add_argument("--out",type=Path,default=Path("phoenix-buildidentity-cross-platform.json"))
    a=p.parse_args(argv)
    try:
        reports={
          "target_a9":load(a.target_a9,"target_a9"),
          "donor_kernel_a8":load(a.donor_audioos_a8,"donor_kernel_a8"),
          "donor_userspace_a13":load(a.donor_ios_a13,"donor_userspace_a13")
        }
        pairs={}
        for left,right in (("donor_kernel_a8","target_a9"),
                           ("donor_kernel_a8","donor_userspace_a13"),
                           ("donor_userspace_a13","target_a9")):
            pairs[left+"_vs_"+right]=pairwise(reports[left],reports[right])
        result={
          "schema_version":1,"tool":"Phoenix BuildIdentity Cross-Platform Comparator",
          "status":"metadata_comparison_only",
          "platforms":{role:{k:v for k,v in data.items() if k!="identities"}|
                       {"build_identity_count":len(data["identities"])} for role,data in reports.items()},
          "pairs":pairs,
          "interpretation":[
            "Every BuildIdentity pair is compared descriptively; no identities are asserted to be equivalent.",
            "Component-name overlap is a naming inventory only and does not prove payload equivalence, digest equality, dependency compatibility, or loadability.",
            "BoardConfig, DeviceClass, Variant, and RestoreBehavior equality are metadata observations, not hardware or restore compatibility evidence.",
            "ProductType is a manifest-level SupportedProductTypes list and is not attributed to an individual BuildIdentity by this inspector.",
            "Missing identities or empty component lists may indicate incomplete extraction rather than absence."
          ],
          "limitations":[
            "The comparator consumes Phoenix IPSW Evidence Inspector JSON and does not reopen IPSW files.",
            "It does not compare component payload bytes, manifests at component level, signatures, tickets, or personalization.",
            "It does not infer whether A8 kernel components or A13 userspace components can run on A9.",
            "No firmware is modified, decrypted, patched, signed, executed, or restored."
          ]
        }
        a.out.parent.mkdir(parents=True,exist_ok=True)
        a.out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        print("Status:",result["status"])
        print("BuildIdentity counts:",{k:v["build_identity_count"] for k,v in result["platforms"].items()})
        print("Report written:",a.out)
        return 0
    except CompareError as exc:
        print("phoenix-buildidentity-cross-platform: error:",exc,file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
