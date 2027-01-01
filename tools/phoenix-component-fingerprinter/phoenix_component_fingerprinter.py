#!/usr/bin/env python3
"""Fingerprint raw ZIP-member payloads referenced by one BuildIdentity.

Hashes bytes returned by Python's ZIP reader. It does not decode IMG4, decrypt,
interpret, patch, sign, or execute any firmware component.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import plistlib
import sys
import zipfile
from pathlib import Path, PurePosixPath

CHUNK=1024*1024
MAX_MANIFEST=64*1024*1024
MAX_COMPONENT=8*1024*1024*1024

class FingerprintError(ValueError):
    pass

def safe_member(name):
    p=PurePosixPath(name)
    return bool(name) and not p.is_absolute() and ".." not in p.parts and "\\" not in name

def hash_stream(stream):
    h=hashlib.sha256()
    size=0
    while True:
        block=stream.read(CHUNK)
        if not block: break
        size+=len(block)
        h.update(block)
    return h.hexdigest(),size

def fingerprint(ipsw:Path, identity_index:int, selected_names=()):
    if not ipsw.is_file():
        raise FingerprintError(f"IPSW not found: {ipsw}")
    with zipfile.ZipFile(ipsw,"r") as archive:
        manifest_names=[n for n in archive.namelist() if n=="BuildManifest.plist"]
        if len(manifest_names)!=1:
            raise FingerprintError(f"expected one root BuildManifest.plist, found {len(manifest_names)}")
        info=archive.getinfo(manifest_names[0])
        if info.file_size>MAX_MANIFEST:
            raise FingerprintError("BuildManifest exceeds size safety limit")
        manifest_bytes=archive.read(info)
        try: manifest=plistlib.loads(manifest_bytes)
        except plistlib.InvalidFileException as exc: raise FingerprintError(f"invalid BuildManifest: {exc}") from exc
        identities=manifest.get("BuildIdentities") if isinstance(manifest,dict) else None
        if not isinstance(identities,list) or not 0<=identity_index<len(identities):
            raise FingerprintError(f"BuildIdentity index {identity_index} is unavailable")
        identity=identities[identity_index]
        if not isinstance(identity,dict) or not isinstance(identity.get("Manifest"),dict):
            raise FingerprintError("selected BuildIdentity has no Manifest dictionary")
        components=identity["Manifest"]
        names=sorted(selected_names) if selected_names else sorted(components)
        unknown=sorted(set(names)-set(components))
        if unknown: raise FingerprintError("component names not in selected BuildIdentity: "+", ".join(unknown))
        results=[]
        archive_names=set(archive.namelist())
        for name in names:
            entry=components[name]
            if not isinstance(entry,dict): 
                results.append({"component":name,"status":"malformed_manifest_entry"})
                continue
            ci=entry.get("Info",{})
            if not isinstance(ci,dict): ci={}
            member=ci.get("Path")
            if not isinstance(member,str) or not safe_member(member):
                results.append({"component":name,"status":"missing_or_unsafe_path","path":member})
                continue
            if member not in archive_names:
                results.append({"component":name,"status":"archive_member_missing","path":member})
                continue
            zi=archive.getinfo(member)
            if zi.file_size<=0 or zi.file_size>MAX_COMPONENT:
                results.append({"component":name,"status":"size_out_of_bounds","path":member,
                                "uncompressed_size_bytes":zi.file_size})
                continue
            with archive.open(zi,"r") as stream:
                digest,size=hash_stream(stream)
            results.append({
              "component":name,"status":"fingerprinted","path":member,
              "sha256_zip_reader_bytes":digest,"uncompressed_size_bytes":size,
              "compressed_size_bytes":zi.compress_size,
              "zip_compression_method":zi.compress_type,
              "manifest_is_encrypted":ci.get("IsEncrypted"),
              "manifest_trusted":ci.get("Trusted"),
              "manifest_digest_present":isinstance(entry.get("Digest"),(bytes,bytearray)),
              "manifest_digest_length":len(entry["Digest"]) if isinstance(entry.get("Digest"),(bytes,bytearray)) else None
            })
        ipsw_hash=hashlib.sha256()
        with ipsw.open("rb") as source:
            for block in iter(lambda:source.read(CHUNK),b""): ipsw_hash.update(block)
        return {
          "schema_version":1,"tool":"Phoenix Component Payload Fingerprinter",
          "status":"raw_payload_fingerprints_only",
          "source":{"ipsw_path":str(ipsw),"ipsw_sha256":ipsw_hash.hexdigest(),
                    "build_manifest_sha256":hashlib.sha256(manifest_bytes).hexdigest(),
                    "product_version":manifest.get("ProductVersion"),
                    "product_build_version":manifest.get("ProductBuildVersion")},
          "build_identity":{"index":identity_index,"variant":identity.get("Info",{}).get("Variant"),
                            "device_class":identity.get("Info",{}).get("DeviceClass"),
                            "board_config":identity.get("Info",{}).get("BoardConfig")},
          "component_count":len(results),"components":results,
          "interpretation":[
            "Hashes cover raw uncompressed ZIP member bytes as exposed by Python's ZIP reader, not necessarily decoded IMG4 payloads or decrypted executable contents.",
            "A matching SHA-256 proves byte equality only for the exact hashed byte streams.",
            "BuildManifest Digest metadata is recorded for presence/length only and is not compared because its encoding and semantics may differ by component.",
            "Component names and hashes do not prove semantic equivalence, signature validity, dependency compatibility, or loadability."
          ],
          "limitations":[
            "No IMG4 parsing, decryption, decompression beyond standard ZIP member reading, firmware patching, signing, execution, or restore is performed.",
            "The selected BuildIdentity index must be verified against the exact IPSW and report.",
            "Encrypted or wrapped components may remain opaque; their raw container hashes are still useful for provenance but not semantic comparison."
          ]
        }

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("ipsw",type=Path)
    p.add_argument("--identity-index",required=True,type=int)
    p.add_argument("--component",action="append",default=[],help="component key from selected BuildIdentity; repeatable (default: all)")
    p.add_argument("--out",type=Path,default=Path("phoenix-component-fingerprints.json"))
    a=p.parse_args(argv)
    try:
        result=fingerprint(a.ipsw,a.identity_index,a.component)
        a.out.parent.mkdir(parents=True,exist_ok=True)
        a.out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        ok=sum(x["status"]=="fingerprinted" for x in result["components"])
        print("Fingerprinted:",ok,"/",len(result["components"]))
        print("Report written:",a.out)
        return 0 if ok==len(result["components"]) else 1
    except (FingerprintError,OSError,zipfile.BadZipFile,KeyError) as exc:
        print("phoenix-component-fingerprinter: error:",exc,file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
