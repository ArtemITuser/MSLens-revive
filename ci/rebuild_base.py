#!/usr/bin/env python3
"""Rebuild the 20026 binary baseline from the public 20014 release asset."""
from __future__ import annotations
import hashlib, importlib.util, sys, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PATCHERS = ROOT / "patchers"
BASE_20014_SHA256 = "ba66f29e9873a6e28036500d8291140ab6eac9a0d7c6adc72333a591e101fefc"

def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def load(name: str):
    spec = importlib.util.spec_from_file_location(name, PATCHERS / f"{name}.py")
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {name}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: rebuild_base.py <20014.apk> <output-dir>")
    source = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    got = sha(source)
    if got != BASE_20014_SHA256:
        raise SystemExit(f"wrong public 20014 release asset: {got}")

    parser = load("arsc_parser_reference")
    parser.BASE_VERSION = "16.0.20729.20014"
    parser.NEW_VERSION = "16.0.20729.20020"
    parser.NEW_VERSION_CODE = 2072920020
    apk20020 = out / "20020_unsigned.apk"
    with zipfile.ZipFile(source, "r") as zin, zipfile.ZipFile(apk20020, "w") as zout:
        bad = zin.testzip()
        if bad:
            raise SystemExit(f"corrupt base zip member: {bad}")
        for info in zin.infolist():
            if parser.signed_entry(info.filename):
                continue
            payload = zin.read(info.filename)
            if info.filename == "AndroidManifest.xml":
                payload = parser.patch_manifest(payload)
            zout.writestr(info, payload)
    if sha(apk20020) == got:
        raise SystemExit("20020 output unexpectedly equals 20014 input")

    p24 = load("build_mslens_20024")
    p24.EXPECTED_BASE_SHA256 = sha(apk20020)
    apk20024 = out / "20024_unsigned.apk"
    p24.build(apk20020, apk20024)

    p25 = load("build_mslens_20025")
    p25.EXPECTED_BASE_SHA256 = sha(apk20024)
    apk20025 = out / "20025_unsigned.apk"
    p25.build(apk20024, apk20025)

    p26 = load("build_mslens_20026")
    p26.EXPECTED_BASE_SHA256 = sha(apk20025)
    apk20026 = out / "20026_unsigned.apk"
    p26.build(apk20025, apk20026)

    print("BASELINE_REBUILD_OK")
    for p in (source, apk20020, apk20024, apk20025, apk20026):
        print(f"{p.name}\t{p.stat().st_size}\t{sha(p)}")

if __name__ == "__main__":
    main()
