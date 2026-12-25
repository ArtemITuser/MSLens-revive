#!/usr/bin/env python3
"""Build the unsigned MS Lens 20028 APK from the exact signed 20027 release."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import re
import sys
import zipfile
from pathlib import Path

BASE_SHA256 = "91ad8aebe3a4563068043da6599733e87d56fc988e291c8d020c169d2c154424"
BASE_VERSION = "16.0.20729.20027"
VERSION_NAME = "16.0.20729.20028"
VERSION_CODE = 2072920028
DEX_RE = re.compile(r"^classes(?:[2-9][0-9]*)?\.dex$")

MARKERS = {
    # Deliberately partial: the old CircleImageView remains in DEX.
    "META-INF/androidx.swiperefreshlayout_swiperefreshlayout.version": b"1.2.0-partial\n",
}

def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def load_manifest_patcher(path: Path):
    spec = importlib.util.spec_from_file_location("arsc_parser_reference", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load binary manifest patcher: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    module.BASE_VERSION = BASE_VERSION
    module.NEW_VERSION = VERSION_NAME
    module.NEW_VERSION_CODE = VERSION_CODE
    return module

def is_signature_record(name: str) -> bool:
    upper = name.upper()
    if upper == "META-INF/MANIFEST.MF":
        return True
    return upper.startswith("META-INF/") and upper.endswith((".SF", ".RSA", ".DSA", ".EC"))

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=Path, required=True)
    ap.add_argument("--merged-dex", type=Path, required=True)
    ap.add_argument("--patchers", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    actual = sha256(args.base)
    if actual != BASE_SHA256:
        raise SystemExit(f"Wrong 20027 baseline APK SHA-256: {actual}")

    patcher_path = args.patchers / "arsc_parser_reference.py"
    if not patcher_path.is_file():
        raise SystemExit(f"Missing manifest patcher: {patcher_path}")
    patcher = load_manifest_patcher(patcher_path)

    dex_files = [
        args.merged_dex / "classes.dex",
        *(args.merged_dex / f"classes{i}.dex" for i in range(2, 7)),
        args.merged_dex / "classes7.dex",
    ]
    for dex in dex_files:
        if not dex.is_file() or dex.stat().st_size == 0:
            raise SystemExit(f"Missing rewritten DEX: {dex}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    seen_markers = set()
    with zipfile.ZipFile(args.base, "r") as source:
        bad_member = source.testzip()
        if bad_member:
            raise SystemExit(f"Corrupt baseline ZIP member: {bad_member}")

        old_dex = {n for n in source.namelist() if DEX_RE.fullmatch(n)}
        expected_old_dex = {"classes.dex"} | {f"classes{i}.dex" for i in range(2, 7)}
        if old_dex != expected_old_dex:
            raise SystemExit(f"Unexpected 20027 DEX set: {sorted(old_dex)}")

        for signature in (n for n in source.namelist() if is_signature_record(n)):
            print(f"STRIP_SIGNATURE\t{signature}")

        with zipfile.ZipFile(args.output, "w", allowZip64=True) as target:
            for info in source.infolist():
                name = info.filename
                if DEX_RE.fullmatch(name) or is_signature_record(name):
                    continue
                payload = source.read(name)
                if name == "AndroidManifest.xml":
                    payload = patcher.patch_manifest(payload)
                if name in MARKERS:
                    payload = MARKERS[name]
                    seen_markers.add(name)
                target.writestr(info, payload)

            if seen_markers != set(MARKERS):
                missing = sorted(set(MARKERS) - seen_markers)
                raise SystemExit(f"Missing existing version markers: {missing}")

            for dex in dex_files:
                info = zipfile.ZipInfo(dex.name)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = 0o644 << 16
                target.writestr(
                    info, dex.read_bytes(),
                    compress_type=zipfile.ZIP_DEFLATED,
                    compresslevel=9,
                )

    with zipfile.ZipFile(args.output, "r") as built:
        bad_member = built.testzip()
        if bad_member:
            raise SystemExit(f"Corrupt output ZIP member: {bad_member}")
        names = set(built.namelist())
        dex_names = sorted(n for n in names if DEX_RE.fullmatch(n))
        expected = ["classes.dex"] + [f"classes{i}.dex" for i in range(2, 8)]
        if dex_names != expected:
            raise SystemExit(f"Unexpected DEX member set: {dex_names}")
        for name, value in MARKERS.items():
            if built.read(name) != value:
                raise SystemExit(f"Partial version marker not updated: {name}")

    print(f"APK_READY\t{args.output}\t{args.output.stat().st_size}\t{sha256(args.output)}")

if __name__ == "__main__":
    main()
