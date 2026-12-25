#!/usr/bin/env python3
"""Build unsigned MS Lens 20030 from the verified 20028 APK and a DEX overlay."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import re
import sys
import zipfile
from pathlib import Path

BASE_SHA256 = "6836fdf34a13eb6d4c8f82edf1b693566f92a1bd0bd17af3186d24fc3ffde5f4"
BASE_VERSION = "16.0.20729.20028"
VERSION_NAME = "16.0.20729.20030"
VERSION_CODE = 2072920030
DEX_RE = re.compile(r"^classes(?:[2-9][0-9]*)?\.dex$")

# Marker files already present in the Lens base APK. Only existing markers are
# updated; no marker is fabricated for a dependency absent from the APK.
MARKERS = {
    "META-INF/androidx.appcompat_appcompat.version": b"1.8.0\n",
    "META-INF/androidx.appcompat_appcompat-resources.version": b"1.8.0\n",
    "META-INF/androidx.core_core.version": b"1.20.0\n",
    "META-INF/androidx.core_core-ktx.version": b"1.20.0\n",
    "META-INF/androidx.activity_activity.version": b"1.13.1\n",
    "META-INF/androidx.fragment_fragment.version": b"1.9.2\n",
    "META-INF/androidx.lifecycle_lifecycle-livedata-core.version": b"2.11.0\n",
    "META-INF/androidx.lifecycle_lifecycle-runtime.version": b"2.11.0\n",
    "META-INF/androidx.lifecycle_lifecycle-runtime-ktx.version": b"2.11.0\n",
    "META-INF/androidx.lifecycle_lifecycle-viewmodel.version": b"2.11.0\n",
    "META-INF/androidx.lifecycle_lifecycle-viewmodel-ktx.version": b"2.11.0\n",
    "META-INF/androidx.lifecycle_lifecycle-viewmodel-savedstate.version": b"2.11.0\n",
    "META-INF/androidx.lifecycle_lifecycle-process.version": b"2.11.0\n",
    "META-INF/androidx.recyclerview_recyclerview.version": b"1.4.0\n",
    "META-INF/androidx.customview_customview.version": b"1.2.0\n",
    "META-INF/androidx.coordinatorlayout_coordinatorlayout.version": b"1.4.0\n",
    "META-INF/androidx.webkit_webkit.version": b"1.18.0\n",
    "META-INF/androidx.browser_browser.version": b"1.10.0\n",
    "META-INF/androidx.emoji2_emoji2.version": b"1.7.0\n",
    "META-INF/androidx.emoji2_emoji2-views-helper.version": b"1.7.0\n",
    "META-INF/androidx.work_work-runtime.version": b"2.12.0\n",
    "META-INF/androidx.work_work-runtime-ktx.version": b"2.12.0\n",
    "META-INF/androidx.room_room-runtime.version": b"2.8.5\n",
    "META-INF/androidx.sqlite_sqlite.version": b"2.7.1\n",
    "META-INF/androidx.sqlite_sqlite-framework.version": b"2.7.1\n",
    "META-INF/androidx.datastore_datastore.version": b"1.3.0\n",
    "META-INF/androidx.datastore_datastore-preferences.version": b"1.3.0\n",
    "META-INF/androidx.camera_camera-camera2.version": b"1.6.2\n",
    "META-INF/androidx.camera_camera-core.version": b"1.6.2\n",
    "META-INF/androidx.camera_camera-lifecycle.version": b"1.6.2\n",
    "META-INF/androidx.camera_camera-view.version": b"1.6.2\n",
    "META-INF/androidx.credentials_credentials.version": b"1.6.0\n",
    "META-INF/androidx.credentials_credentials-play-services-auth.version": b"1.6.0\n",
    "META-INF/androidx.security_security-crypto.version": b"1.1.0\n",
    "META-INF/com.google.android.material_material.version": b"1.14.0\n",
    "META-INF/com.google.dagger_dagger.version": b"2.61\n",
    "META-INF/com.google.dagger_hilt-android.version": b"2.61\n",
    "META-INF/com.google.dagger_hilt-core.version": b"2.61\n",
    "META-INF/kotlinx_coroutines_android.version": b"1.11.0\n",
    "META-INF/kotlinx_coroutines_core.version": b"1.11.0\n",
    "META-INF/kotlinx_coroutines_guava.version": b"1.11.0\n",
    "META-INF/androidx.arch.core_core-runtime.version": b"2.2.0\n",
    "META-INF/androidx.startup_startup-runtime.version": b"1.2.0\n",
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

def dex_index(name: str) -> int:
    if name == "classes.dex":
        return 1
    return int(name[7:-4])

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=Path, required=True)
    ap.add_argument("--merged-dex", type=Path, required=True)
    ap.add_argument("--patchers", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    digest = sha256(args.base)
    if digest != BASE_SHA256:
        raise SystemExit(f"Wrong 20028 baseline SHA-256: {digest}")

    patcher_path = args.patchers / "arsc_parser_reference.py"
    if not patcher_path.is_file():
        raise SystemExit(f"Missing manifest patcher: {patcher_path}")
    patcher = load_manifest_patcher(patcher_path)

    dex_files = sorted(
        (p for p in args.merged_dex.iterdir() if DEX_RE.fullmatch(p.name)),
        key=lambda p: dex_index(p.name),
    )
    if len(dex_files) < 8:
        raise SystemExit(f"Expected 7 rewritten baseline DEX files plus overlay, found {len(dex_files)}")
    expected = list(range(1, len(dex_files) + 1))
    actual = [dex_index(p.name) for p in dex_files]
    if actual != expected:
        raise SystemExit(f"Non-contiguous output DEX sequence: {actual}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    updated_markers: list[str] = []
    skipped_markers: list[str] = []
    with zipfile.ZipFile(args.base, "r") as source:
        bad_member = source.testzip()
        if bad_member:
            raise SystemExit(f"Corrupt baseline ZIP member: {bad_member}")

        source_names = set(source.namelist())
        old_dex = {n for n in source_names if DEX_RE.fullmatch(n)}
        expected_old_dex = {"classes.dex"} | {f"classes{i}.dex" for i in range(2, 8)}
        if old_dex != expected_old_dex:
            raise SystemExit(f"Unexpected 20028 DEX set: {sorted(old_dex)}")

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
                    updated_markers.append(name)
                target.writestr(info, payload)

            # Existing markers only: keep APK metadata honest and don't invent
            # entries for components not bundled in the original Lens package.
            skipped_markers = sorted(set(MARKERS) - source_names)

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
        dex_names = sorted((n for n in names if DEX_RE.fullmatch(n)), key=dex_index)
        if dex_names != [p.name for p in dex_files]:
            raise SystemExit(f"Unexpected output DEX set: {dex_names}")
        signatures = [n for n in names if is_signature_record(n)]
        if signatures:
            raise SystemExit(f"Unsigned output still contains signature records: {signatures}")
        for name in updated_markers:
            if built.read(name) != MARKERS[name]:
                raise SystemExit(f"Version marker mismatch: {name}")
        # The resource table and every res/* asset are intentionally preserved.
        if built.read("resources.arsc") != source.read("resources.arsc"):
            raise SystemExit("Resource table unexpectedly changed during binary build")

    print(f"UPDATED_MARKERS\t{len(updated_markers)}")
    for marker in sorted(updated_markers):
        print(f"  {marker}\t{MARKERS[marker].decode().strip()}")
    print(f"BASE_MARKERS_NOT_PRESENT\t{len(skipped_markers)}")
    print(f"APK_READY\t{args.output}\t{args.output.stat().st_size}\t{sha256(args.output)}")

if __name__ == "__main__":
    main()
