#!/usr/bin/env python3
"""Static regression checks for the unsigned Lens 20027 binary candidate."""
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import zipfile
from pathlib import Path

DEX_RE = re.compile(r"^classes(?:[2-9][0-9]*)?\.dex$")

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def run(cmd: list[str]) -> str:
    p = subprocess.run(cmd, check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.stdout

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=Path, required=True)
    ap.add_argument("--apk", type=Path, required=True)
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--aapt", type=Path, required=True)
    args = ap.parse_args()

    with zipfile.ZipFile(args.base) as old, zipfile.ZipFile(args.apk) as new:
        if old.testzip() or new.testzip():
            raise SystemExit("ZIP CRC check failed")
        old_names, new_names = set(old.namelist()), set(new.namelist())
        old_dex = {n for n in old_names if DEX_RE.fullmatch(n)}
        new_dex = sorted(n for n in new_names if DEX_RE.fullmatch(n))
        if len(old_dex) != 5:
            raise SystemExit(f"Expected 5 baseline DEX files, found {len(old_dex)}")
        expected_dex = ["classes.dex"] + [f"classes{i}.dex" for i in range(2, 7)]
        if new_dex != expected_dex:
            raise SystemExit(f"Unexpected DEX members: {new_dex}")
        for dex_name in new_dex:
            if new.getinfo(dex_name).compress_type != zipfile.ZIP_DEFLATED:
                raise SystemExit(f"DEX member is not compressed: {dex_name}")
        if args.apk.stat().st_size >= 90 * 1024 * 1024:
            raise SystemExit("APK unexpectedly exceeds 90 MiB; DEX compression may have regressed")

        changed_allowed = {
            "AndroidManifest.xml",
            "META-INF/androidx.exifinterface_exifinterface.version",
            "META-INF/androidx.tracing_tracing.version",
            *old_dex,
            "classes6.dex",
        }
        changed = []
        for name in sorted(old_names | new_names):
            if name in changed_allowed:
                continue
            if name not in old_names or name not in new_names or old.read(name) != new.read(name):
                changed.append(name)
        if changed:
            raise SystemExit("Unexpected non-DEX/resource changes: " + ", ".join(changed[:30]))

        if old.read("res/DZ.xml") != new.read("res/DZ.xml"):
            raise SystemExit("Settings/attribution resource unexpectedly changed")

        for name in sorted(n for n in old_names if n.startswith("lib/")):
            if old.read(name) != new.read(name):
                raise SystemExit(f"Native library changed unexpectedly: {name}")

        if new.read("META-INF/androidx.exifinterface_exifinterface.version") != b"1.4.2\n":
            raise SystemExit("ExifInterface version marker mismatch")
        if new.read("META-INF/androidx.tracing_tracing.version") != b"2.0.5\n":
            raise SystemExit("Tracing version marker mismatch")

        signatures = [
            n for n in new_names
            if n.upper().startswith("META-INF/")
            and n.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))
        ]
        if signatures:
            raise SystemExit(f"Unsigned output contains signature records: {signatures}")

    badging = run([str(args.aapt), "dump", "badging", str(args.apk)])
    if "package: name='com.microsoft.office.officelens' versionCode='2072920027' versionName='16.0.20729.20027'" not in badging:
        raise SystemExit("Manifest package/version check failed")

    overlay_report = args.report.read_text(encoding="utf-8")
    if "Static DEX checks: PASS" not in overlay_report:
        raise SystemExit("DEX validation report missing PASS")
    if "Landroidx/exifinterface/media/ExifInterface;" not in overlay_report:
        raise SystemExit("ExifInterface overlay absent from report")
    if "Landroidx/tracing/TraceApi29Impl;" not in overlay_report:
        raise SystemExit("TraceApi29Impl overlay absent from report")

    digest = hashlib.sha256(args.apk.read_bytes()).hexdigest()
    lines = [
        "# MS Lens 16.0.20729.20027 — отчёт статической проверки",
        "",
        f"- APK: {args.apk.name}",
        f"- SHA-256: `{digest}`",
        "- База: 16.0.20729.20026 (точный хеш проверен до сборки)",
        "- Обновления: AndroidX ExifInterface 1.4.2; AndroidX Tracing 2.0.5",
        "- Существующие ресурсы и экран настроек: без изменений",
        "- Все 5 исходных DEX пересобраны с удалением заменённых классов; новый overlay записан как classes6.dex.",
        "- Native-библиотеки: без изменений.",
        "- ZIP CRC, версия манифеста, набор DEX, version markers: PASS.",
        "",
        "## Ограничения проверки",
        "",
        "- Это unsigned APK.",
        "- Проверки DEX/API и структуры APK статические.",
        "- Установка и запуск на POCO / Android 16 в этой среде не выполнялись.",
        "- Полное обновление AppCompat, Core, Material, CameraX, Microsoft MAM/OneDrive не выполнялось.",
        "- Изменения не доказывают устранение периодического startup crash; для него нужен свежий crash log с устройства.",
        "",
        "## Выбранные классы",
        "",
        overlay_report,
    ]
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"STATIC_TESTS_PASS\t{digest}")

if __name__ == "__main__":
    main()
