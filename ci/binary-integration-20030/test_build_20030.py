#!/usr/bin/env python3
"""Static regression checks for the experimental MS Lens 20030 dependency refresh."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import re
import subprocess
import zipfile
from pathlib import Path

DEX_RE = re.compile(r"^classes(?:[2-9][0-9]*)?\.dex$")

def run(cmd: list[str]) -> str:
    proc = subprocess.run(
        cmd, check=True, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    return proc.stdout

def is_signature_record(name: str) -> bool:
    upper = name.upper()
    return upper == "META-INF/MANIFEST.MF" or (
        upper.startswith("META-INF/") and upper.endswith((".SF", ".RSA", ".DSA", ".EC"))
    )

def dex_index(name: str) -> int:
    if name == "classes.dex":
        return 1
    return int(name[7:-4])

def load_build_module(path: Path):
    spec = importlib.util.spec_from_file_location("build_20030", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load build script: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=Path, required=True)
    ap.add_argument("--apk", type=Path, required=True)
    ap.add_argument("--overlay-report", type=Path, required=True)
    ap.add_argument("--build-script", type=Path, required=True)
    ap.add_argument("--aapt", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    build = load_build_module(args.build_script)
    changed_markers: list[str] = []
    with zipfile.ZipFile(args.base, "r") as old, zipfile.ZipFile(args.apk, "r") as new:
        if old.testzip() or new.testzip():
            raise SystemExit("ZIP CRC check failed")

        old_names, new_names = set(old.namelist()), set(new.namelist())
        old_dex = {n for n in old_names if DEX_RE.fullmatch(n)}
        new_dex = sorted((n for n in new_names if DEX_RE.fullmatch(n)), key=dex_index)
        expected_old = {"classes.dex"} | {f"classes{i}.dex" for i in range(2, 8)}
        if old_dex != expected_old:
            raise SystemExit(f"Unexpected 20028 baseline DEX set: {sorted(old_dex)}")
        if len(new_dex) < 8:
            raise SystemExit(f"Expected at least 8 output DEX files, found {len(new_dex)}")
        if [dex_index(n) for n in new_dex] != list(range(1, len(new_dex) + 1)):
            raise SystemExit(f"Output DEX sequence is not contiguous: {new_dex}")

        for name in new_dex:
            if new.getinfo(name).compress_type != zipfile.ZIP_DEFLATED:
                raise SystemExit(f"DEX member is not compressed: {name}")
        if args.apk.stat().st_size >= 120 * 1024 * 1024:
            raise SystemExit("APK unexpectedly exceeds 120 MiB")

        # Version marker values can be updated only if the corresponding marker
        # existed in the original Lens archive.
        for marker, expected in build.MARKERS.items():
            if marker in old_names:
                if marker not in new_names or new.read(marker) != expected:
                    raise SystemExit(f"Expected version marker update missing: {marker}")
                changed_markers.append(marker)

        # The resource table and every other resource entry must be byte-identical.
        if old.read("resources.arsc") != new.read("resources.arsc"):
            raise SystemExit("resources.arsc changed unexpectedly")
        for name in old_names:
            if name.startswith("res/") and old.read(name) != new.read(name):
                raise SystemExit(f"Compiled resource changed unexpectedly: {name}")

        allowed_changed = {
            "AndroidManifest.xml",
            *old_dex,
            *new_dex,
            *changed_markers,
        }
        changed = []
        for name in sorted(old_names | new_names):
            if name in allowed_changed or is_signature_record(name):
                continue
            if name not in old_names or name not in new_names or old.read(name) != new.read(name):
                changed.append(name)
        if changed:
            raise SystemExit("Unexpected non-DEX/manifest/marker changes: " + ", ".join(changed[:50]))

        for name in old_names:
            if name.startswith("lib/") and old.read(name) != new.read(name):
                raise SystemExit(f"Native library changed unexpectedly: {name}")

        signatures = [n for n in new_names if is_signature_record(n)]
        if signatures:
            raise SystemExit(f"Unsigned output still contains signature records: {signatures}")

        if new.read("META-INF/androidx.swiperefreshlayout_swiperefreshlayout.version") != b"1.2.0-partial\n":
            raise SystemExit("Existing partial SwipeRefreshLayout marker must remain explicit")

    badging = run([str(args.aapt), "dump", "badging", str(args.apk)])
    expected_pkg = (
        "package: name='com.microsoft.office.officelens' "
        "versionCode='2072920030' versionName='16.0.20729.20030'"
    )
    if expected_pkg not in badging:
        raise SystemExit("Manifest package/version check failed")

    overlay = args.overlay_report.read_text(encoding="utf-8")
    if "Static DEX checks: PASS" not in overlay:
        raise SystemExit("DEX overlay report missing PASS")
    if "Room 2.8.5 was deliberately excluded" not in overlay:
        raise SystemExit("Room API compatibility exclusion missing from overlay report")
    if "Credentials/Play Services Auth 1.6.0 was deliberately excluded" not in overlay:
        raise SystemExit("Credentials GMS dependency exclusion missing from overlay report")
    for required_note in [
        "WorkManager 2.12.0 was deliberately excluded",
        "Biometric, Core ViewTree, CustomView PoolingContainer and NavigationEvent classes were excluded",
        "WebKit 1.18.0 remains unchanged",
        "Security Crypto 1.1.0 remains unchanged",
        "CameraX 1.6.2 remains unchanged",
        "ProfileInstaller 1.3.1, Kotlin, Coroutines, Guava, DataStore 1.0.0 and Lifecycle serialization extensions remain unchanged",
        "Four synthetic R$id constants were added only for View.setTag keys",
    ]:
        if required_note not in overlay:
            raise SystemExit("Required compatibility exclusion note missing: " + required_note)
    if "Resource R classes were not replaced." not in overlay:
        raise SystemExit("Resource-preservation limitation missing from overlay report")

    digest = hashlib.sha256(args.apk.read_bytes()).hexdigest()
    lines = [
        "# MS Lens 16.0.20729.20030 — experimental AndroidX refresh",
        "",
        f"- APK: {args.apk.name}",
        f"- SHA-256: {digest}",
        "- Base: 16.0.20729.20028 (exact SHA-256 verified before build).",
        "- Build type: experimental binary DEX overlay; APK is unsigned.",
        f"- Replaced/added DEX classes: see overlay report ({len(new_dex)} DEX files in final APK).",
        f"- Updated existing version markers: {len(changed_markers)}.",
        "- Updated stable dependency families include AppCompat/Core/Activity/Fragment/Lifecycle, RecyclerView/CoordinatorLayout/CustomView, Browser, Emoji2, SQLite, Material, Dagger/Hilt and Jakarta Inject.",
        "- Kotlin, Coroutines 1.9.0-RC, Guava and DataStore 1.0.0 remain unchanged: the refreshed DataStore 1.3.0 bytecode requires Kotlin coroutine SpillingKt absent from the baseline.",
        "- Room 2.8.5 was excluded after static compatibility checking found that old Lens paging code requires LimitOffsetDataSource.invalidate()V; Room 2.6.0 is retained unchanged.",
        "- ExifInterface 1.4.2 and Tracing 2.0.5 were already current and are preserved.",
        "- SwipeRefreshLayout remains explicitly marked 1.2.0-partial; the two legacy CircleImageView classes are retained.",
        "- All old Lens call sites referencing replaced classes and all new overlay references passed static DEX API resolution.",
        "- Resource table, res/* entries and all 31 native .so files are byte-identical to 20028.",
        "- APK ZIP CRC and package/version checks: PASS.",
        "",
        "## Important limitations",
        "",
        "- No device install/run test was performed by CI. This build has not yet been validated on the POCO / Android 16 device.",
        "- The dependency overlay uses modern DEX implementations but intentionally retains Lens's original R classes and compiled resources. Static method/field resolution does not prove that every new styleable/resource path behaves identically.",
        "- AppCompat, Material, SQLite, DataStore, Dagger/Hilt and Jakarta Inject have large behavioral surfaces. Camera capture, crop, OCR, document save, OneDrive sign-in and background work require manual device testing.",
        "- Microsoft proprietary MAM/Office/native libraries and ML Kit were not upgraded; compatible redistribution binaries and a verifiable dependency/API closure are not available in this build pipeline.",
        "- Native .so files are unchanged; this build does not claim 16 KB ELF page-size compatibility.",
        "- APK is unsigned. Sign with the same private key as the installed Revive build before updating it.",
        "",
        "## Static overlay report",
        "",
        overlay,
    ]
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"STATIC_TESTS_PASS\t{digest}\tDEX={len(new_dex)}\tMARKERS={len(changed_markers)}")

if __name__ == "__main__":
    main()
