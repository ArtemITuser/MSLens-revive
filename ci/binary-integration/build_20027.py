#!/usr/bin/env python3
"""Patch the exact 20026 APK with a verified ExifInterface/Tracing DEX overlay."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import re
import sys
import zipfile
from pathlib import Path

BASE_SHA256 = "13e13dc5017771325d9b224954f2a4967712dce1fab8ff67b5f69f05b28e356f"
VERSION_NAME = "16.0.20729.20027"
VERSION_CODE = 2072920027
DEX_RE = re.compile(r"^classes(?:[2-9][0-9]*)?\.dex$")

MARKERS = {
    "META-INF/androidx.exifinterface_exifinterface.version": b"1.4.2\n",
    "META-INF/androidx.tracing_tracing.version": b"2.0.5\n",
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
    module.BASE_VERSION = "16.0.20729.20026"
    module.NEW_VERSION = VERSION_NAME
    module.NEW_VERSION_CODE = VERSION_CODE
    return module

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=Path, required=True)
    ap.add_argument("--merged-dex", type=Path, required=True)
    ap.add_argument("--patchers", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    actual = sha256(args.base)
    if actual != BASE_SHA256:
        raise SystemExit(f"Wrong baseline APK SHA-256: {actual}")

    patcher_path = args.patchers / "arsc_parser_reference.py"
    if not patcher_path.is_file():
        raise SystemExit(f"Missing manifest patcher: {patcher_path}")
    patcher = load_manifest_patcher(patcher_path)

    dex_files = [
        args.merged_dex / "classes.dex",
        args.merged_dex / "classes2.dex",
        args.merged_dex / "classes3.dex",
        args.merged_dex / "classes4.dex",
        args.merged_dex / "classes5.dex",
        args.merged_dex / "classes6.dex",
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

        signed = [
            name for name in source.namelist()
            if name.upper().startswith("META-INF/")
            and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))
        ]
        if signed:
            raise SystemExit("Baseline unexpectedly contains APK signature entries")

        with zipfile.ZipFile(args.output, "w") as target:
            for info in source.infolist():
                name = info.filename
                if DEX_RE.fullmatch(name):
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
                raise SystemExit(f"Missing META-INF version markers: {missing}")

            for index, dex in enumerate(dex_files, start=1):
                name = "classes.dex" if index == 1 else f"classes{index}.dex"
                info = zipfile.ZipInfo(name)
                # Keep DEX entries compressed, matching the original Lens APK.
                # This avoids expanding the APK by ~35 MB after DEX reserialization.
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                target.writestr(info, dex.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)

    with zipfile.ZipFile(args.output, "r") as built:
        bad_member = built.testzip()
        if bad_member:
            raise SystemExit(f"Corrupt output ZIP member: {bad_member}")
        names = set(built.namelist())
        dex_names = sorted(
            name for name in names
            if DEX_RE.fullmatch(name)
        )
        expected = ["classes.dex"] + [f"classes{i}.dex" for i in range(2, 7)]
        if dex_names != expected:
            raise SystemExit(f"Unexpected DEX member set: {dex_names}")
        for name, value in MARKERS.items():
            if built.read(name) != value:
                raise SystemExit(f"Version marker not updated: {name}")

    print(f"APK_READY\t{args.output}\t{args.output.stat().st_size}\t{sha256(args.output)}")

if __name__ == "__main__":
    main()
