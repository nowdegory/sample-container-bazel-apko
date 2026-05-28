#!/usr/bin/env python3
"""Build a CycloneDX 1.6 SBOM from an apko.lock.json plus Go module info.

Deterministic: no timestamps, serialNumber derived from a hash of inputs.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import uuid


def b64_to_hex(b64: str) -> str:
    return base64.b64decode(b64).hex()


def apk_component(pkg: dict) -> dict:
    name = pkg["name"]
    version = pkg["version"]
    arch = pkg.get("architecture", "")
    url = pkg.get("url", "")
    purl = f"pkg:apk/wolfi/{name}@{version}"
    if arch:
        purl += f"?arch={arch}"

    comp = {
        "type": "library",
        "bom-ref": purl,
        "name": name,
        "version": version,
        "purl": purl,
    }

    data_checksum = pkg.get("data", {}).get("checksum", "")
    if data_checksum.startswith("sha256-"):
        comp["hashes"] = [{"alg": "SHA-256", "content": b64_to_hex(data_checksum[len("sha256-"):])}]

    if url:
        comp["externalReferences"] = [{"type": "distribution", "url": url}]

    return comp


_REQUIRE_BLOCK_RE = re.compile(r"^require\s*\(\s*$")
_REQUIRE_SINGLE_RE = re.compile(r"^require\s+(\S+)\s+(\S+)(\s+//\s*indirect)?\s*$")
_REQUIRE_LINE_RE = re.compile(r"^\s*(\S+)\s+(\S+)(\s+//\s*indirect)?\s*$")


def parse_go_mod(path: str) -> list[tuple[str, str, bool]]:
    """Return list of (module, version, indirect) from a go.mod file."""
    out: list[tuple[str, str, bool]] = []
    with open(path) as f:
        lines = f.readlines()

    in_block = False
    for raw in lines:
        line = raw.split("//", 1)[0].rstrip() if "// indirect" not in raw else raw.rstrip()
        if not in_block:
            m = _REQUIRE_SINGLE_RE.match(raw.strip())
            if m:
                out.append((m.group(1), m.group(2), bool(m.group(3))))
                continue
            if _REQUIRE_BLOCK_RE.match(raw.strip()):
                in_block = True
                continue
        else:
            stripped = raw.strip()
            if stripped == ")":
                in_block = False
                continue
            if not stripped or stripped.startswith("//"):
                continue
            m = _REQUIRE_LINE_RE.match(raw)
            if m:
                out.append((m.group(1), m.group(2), bool(m.group(3))))
    return out


def parse_go_sum(path: str) -> dict[tuple[str, str], str]:
    """Return {(module, version): h1_hash} from a go.sum file (module hashes only, not /go.mod)."""
    hashes: dict[tuple[str, str], str] = {}
    with open(path) as f:
        for raw in f:
            parts = raw.strip().split()
            if len(parts) != 3:
                continue
            module, version, h = parts
            if version.endswith("/go.mod"):
                continue
            if h.startswith("h1:"):
                hashes[(module, version)] = h
    return hashes


def go_component(module: str, version: str, indirect: bool, h1_hash: str | None) -> dict:
    purl = f"pkg:golang/{module}@{version}"
    comp = {
        "type": "library",
        "bom-ref": purl,
        "name": module,
        "version": version,
        "purl": purl,
    }
    properties: list[dict] = []
    if indirect:
        properties.append({"name": "go:indirect", "value": "true"})
    if h1_hash:
        properties.append({"name": "go:h1", "value": h1_hash})
    if properties:
        comp["properties"] = properties
    return comp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", required=True, help="path to apko.lock.json")
    ap.add_argument("--go-mod", required=True, help="path to go.mod")
    ap.add_argument("--go-sum", required=True, help="path to go.sum")
    ap.add_argument("--app-name", required=True)
    ap.add_argument("--app-version", default="0.0.0")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    with open(args.lock, "rb") as f:
        lock_bytes = f.read()
    with open(args.go_mod, "rb") as f:
        gomod_bytes = f.read()
    with open(args.go_sum, "rb") as f:
        gosum_bytes = f.read()

    lock = json.loads(lock_bytes)
    apk_components = [apk_component(p) for p in lock.get("contents", {}).get("packages", [])]

    go_modules = parse_go_mod(args.go_mod)
    h1_hashes = parse_go_sum(args.go_sum)
    go_components = [
        go_component(m, v, indirect, h1_hashes.get((m, v)))
        for m, v, indirect in go_modules
    ]

    app_purl = f"pkg:generic/{args.app_name}@{args.app_version}"
    root_component = {
        "type": "application",
        "bom-ref": app_purl,
        "name": args.app_name,
        "version": args.app_version,
        "purl": app_purl,
    }

    serial_seed = hashlib.sha256()
    serial_seed.update(lock_bytes)
    serial_seed.update(gomod_bytes)
    serial_seed.update(gosum_bytes)
    serial_seed.update(args.app_name.encode())
    serial_seed.update(args.app_version.encode())
    serial = uuid.UUID(bytes=serial_seed.digest()[:16], version=4)

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "apko-lock-to-cyclonedx",
                        "version": "0.2.0",
                    }
                ]
            },
            "component": root_component,
        },
        "components": apk_components + go_components,
    }

    with open(args.output, "w") as f:
        json.dump(sbom, f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
