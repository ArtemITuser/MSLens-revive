#!/usr/bin/env python3
"""Extract Android-variant AAR classes and D8 them into audit overlays."""
from __future__ import annotations

import argparse
import subprocess
import zipfile
from pathlib import Path

def extract_group(group: Path, out: Path) -> list[Path]:
    jars: list[Path] = []
    out.mkdir(parents=True, exist_ok=True)
    for artifact in sorted(group.iterdir()):
        if artifact.suffix == ".jar":
            target = out / artifact.name
            target.write_bytes(artifact.read_bytes())
            jars.append(target)
        elif artifact.suffix == ".aar":
            try:
                with zipfile.ZipFile(artifact) as archive:
                    names = archive.namelist()
                    if "classes.jar" in names:
                        target = out / (artifact.stem + "__classes.jar")
                        target.write_bytes(archive.read("classes.jar"))
                        jars.append(target)
                    for name in names:
                        if name.startswith("libs/") and name.endswith(".jar"):
                            target = out / (artifact.stem + "__" + Path(name).name)
                            target.write_bytes(archive.read(name))
                            jars.append(target)
            except zipfile.BadZipFile as exc:
                raise RuntimeError(f"Corrupt AAR: {artifact}") from exc
    return jars

def run_d8(d8: Path, android_jar: Path, jars: list[Path], out: Path) -> str:
    out.mkdir(parents=True, exist_ok=True)
    if not jars:
        raise RuntimeError("No class JARs found in Android runtime dependency set")
    cmd = [
        str(d8), "--min-api", "24", "--lib", str(android_jar),
        "--output", str(out),
    ]
    cmd.extend(str(path) for path in jars)
    proc = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (out / "d8.log").write_text(proc.stdout, encoding="utf-8")
    if proc.returncode:
        raise RuntimeError("D8 failed; see " + str(out / "d8.log"))
    dexes = sorted(out.glob("classes*.dex"))
    if not dexes:
        raise RuntimeError("D8 completed without emitting classes*.dex")
    return ",".join(f"{dex.name}:{dex.stat().st_size}" for dex in dexes)

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--resolved", type=Path, required=True)
    ap.add_argument("--android-jar", type=Path, required=True)
    ap.add_argument("--d8", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    args.output.mkdir(parents=True, exist_ok=True)
    source = args.resolved / "androidRuntime"
    if not source.is_dir():
        raise SystemExit(f"Android runtime artifact folder missing: {source}")

    jars = extract_group(source, args.output / "jars" / "androidRuntime")
    dex_report = run_d8(
        args.d8,
        args.android_jar,
        jars,
        args.output / "dex" / "androidRuntime",
    )

    lines = [
        "configuration\tstatus\tjar_count\tdex_files",
        f"androidRuntime\tD8_OK\t{len(jars)}\t{dex_report}",
    ]
    (args.output / "d8-groups.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
