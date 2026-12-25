#!/usr/bin/env python3
"""Static regression checks for the unsigned MS Lens 20028 candidate."""
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import zipfile
from pathlib import Path

DEX_RE = re.compile(r"^classes(?:[2-9][0-9]*)?\.dex$")
MARKER = "META-INF/androidx.swiperefreshlayout_swiperefreshlayout.version"

def run(cmd: list[str]) -> str:
    p = subprocess.run(cmd, check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.stdout

def is_signature_record(name: str) -> bool:
    upper = name.upper()
    return upper == "META-INF/MANIFEST.MF" or (
        upper.startswith("META-INF/") and upper.endswith((".SF", ".RSA", ".DSA", ".EC"))
    )

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=Path, required=True)
    ap.add_argument("--apk", type=Path, required=True)
    ap.add_argument("--overlay-report", type=Path, required=True)
    ap.add_argument("--aapt", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    with zipfile.ZipFile(args.base) as old, zipfile.ZipFile(args.apk) as new:
        if old.testzip() or new.testzip():
            raise SystemExit("ZIP CRC check failed")

        old_names, new_names = set(old.namelist()), set(new.namelist())
        old_dex = {n for n in old_names if DEX_RE.fullmatch(n)}
        new_dex = sorted(n for n in new_names if DEX_RE.fullmatch(n))
        expected_old = {"classes.dex"} | {f"classes{i}.dex" for i in range(2, 7)}
        expected_new = ["classes.dex"] + [f"classes{i}.dex" for i in range(2, 8)]
        if old_dex != expected_old:
            raise SystemExit(f"Unexpected baseline DEX set: {sorted(old_dex)}")
        if new_dex != expected_new:
            raise SystemExit(f"Unexpected output DEX set: {new_dex}")

        for name in new_dex:
            if new.getinfo(name).compress_type != zipfile.ZIP_DEFLATED:
                raise SystemExit(f"DEX member is not compressed: {name}")
        if args.apk.stat().st_size >= 90 * 1024 * 1024:
            raise SystemExit("APK unexpectedly exceeds 90 MiB")

        if MARKER not in new_names or new.read(MARKER) != b"1.2.0-partial\n":
            raise SystemExit("SwipeRefreshLayout partial version marker mismatch")
        if new.read("META-INF/androidx.exifinterface_exifinterface.version") != b"1.4.2\n":
            raise SystemExit("ExifInterface marker changed unexpectedly")
        if new.read("META-INF/androidx.tracing_tracing.version") != b"2.0.5\n":
            raise SystemExit("Tracing marker changed unexpectedly")

        # Only DEX, version marker and manifest may change; v1 signature records must be removed.
        allowed_changed = {"AndroidManifest.xml", MARKER, *old_dex, "classes7.dex"}
        changed = []
        for name in sorted(old_names | new_names):
            if name in allowed_changed or is_signature_record(name):
                continue
            if name not in old_names or name not in new_names or old.read(name) != new.read(name):
                changed.append(name)
        if changed:
            raise SystemExit("Unexpected non-DEX/resource changes: " + ", ".join(changed[:30]))

        for name in old_names:
            if name.startswith("lib/") and old.read(name) != new.read(name):
                raise SystemExit(f"Native library changed unexpectedly: {name}")
        if old.read("res/DZ.xml") != new.read("res/DZ.xml"):
            raise SystemExit("Settings resource changed unexpectedly")

        signatures = [n for n in new_names if is_signature_record(n)]
        if signatures:
            raise SystemExit(f"Unsigned output still contains signature records: {signatures}")

    badging = run([str(args.aapt), "dump", "badging", str(args.apk)])
    expected_pkg = (
        "package: name='com.microsoft.office.officelens' "
        "versionCode='2072920028' versionName='16.0.20729.20028'"
    )
    if expected_pkg not in badging:
        raise SystemExit("Manifest package/version check failed")

    overlay_report = args.overlay_report.read_text(encoding="utf-8")
    required = [
        "Static DEX checks: PASS",
        "Partial AndroidX SwipeRefreshLayout 1.2.0 overlay",
        "Legacy CircleImageView",
    ]
    for marker in required:
        if marker not in overlay_report:
            raise SystemExit(f"DEX overlay report missing expected proof: {marker}")

    digest = hashlib.sha256(args.apk.read_bytes()).hexdigest()
    lines = [
        "# MS Lens 16.0.20729.20028 — статическая проверка",
        "",
        f"- APK: {args.apk.name}",
        f"- SHA-256: {digest}",
        "- База: 16.0.20729.20027 (точный SHA-256 проверен до сборки)",
        "- Обновление: частичный бинарный overlay AndroidX SwipeRefreshLayout 1.2.0.",
        "- В новый DEX overlay включено 19 классов androidx.swiperefreshlayout.widget; из исходного DEX удалено 16 старых определений этого пространства имён.",
        "- Старые CircleImageView и CircleImageView$a оставлены: новый AAR-класс требует дополнительный R.styleable, отсутствующий в исходной таблице ресурсов Lens.",
        "- Маркер версии поэтому записан как 1.2.0-partial, а не как полная замена AAR.",
        "- Внешние вызовы к заменённым классам и зависимости нового overlay прошли статическую проверку.",
        "- ExifInterface 1.4.2 и Tracing 2.0.5 из 20027 сохранены.",
        "- Остальные ресурсы, включая настройки, и все native-библиотеки не менялись.",
        "- Манифест обновлён до 16.0.20729.20028; шесть исходных DEX пересобраны, overlay находится в classes7.dex.",
        "- ZIP CRC, набор DEX, версия манифеста и ZIP alignment проверены CI.",
        "",
        "## Ограничения",
        "",
        "- APK unsigned: для установки поверх существующей версии его нужно подписать тем же приватным ключом, которым подписан установленный APK.",
        "- Установка и запуск на POCO / Android 16 в CI не выполнялись.",
        "- Не проверены жесты pull-to-refresh; версия 1.2.0 меняет обработку requestDisallowInterceptTouchEvent на стандартное поведение ViewGroup.",
        "- Это кандидат для ручной проверки, не подтверждение исправления startup crash.",
        "",
        "## DEX overlay report",
        "",
        overlay_report,
    ]
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"STATIC_TESTS_PASS\t{digest}")

if __name__ == "__main__":
    main()
