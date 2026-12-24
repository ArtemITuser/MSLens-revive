#!/usr/bin/env python3
"""Extract AAR classes and run D8 on each candidate group without relinking Lens."""
from __future__ import annotations
import argparse, subprocess, zipfile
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
                with zipfile.ZipFile(artifact) as z:
                    names = z.namelist()
                    if "classes.jar" in names:
                        target = out / (artifact.stem + "__classes.jar")
                        target.write_bytes(z.read("classes.jar"))
                        jars.append(target)
                    for name in names:
                        if name.startswith("libs/") and name.endswith(".jar"):
                            target = out / (artifact.stem + "__" + Path(name).name)
                            target.write_bytes(z.read(name))
                            jars.append(target)
            except zipfile.BadZipFile as e:
                raise RuntimeError(f"Corrupt AAR: {artifact}") from e
    return jars

def run_d8(d8: Path, android_jar: Path, jars: list[Path], out: Path) -> str:
    out.mkdir(parents=True, exist_ok=True)
    if not jars:
        return "NO_BYTECODE"
    cmd = [str(d8), "--min-api", "24", "--lib", str(android_jar), "--output", str(out)]
    cmd.extend(str(p) for p in jars)
    proc = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (out / "d8.log").write_text(proc.stdout, encoding="utf-8")
    if proc.returncode:
        return "D8_FAILED"
    dexes = sorted(out.glob("classes*.dex"))
    return "D8_OK:" + ",".join(f"{d.name}:{d.stat().st_size}" for d in dexes)

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--resolved", type=Path, required=True)
    ap.add_argument("--android-jar", type=Path, required=True)
    ap.add_argument("--d8", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    statuses = []
    for group in ("binaryUi", "binaryData", "binaryCamera", "binaryIdentity", "latestApi37Audit"):
        source = args.resolved / group
        if not source.exists():
            statuses.append((group, "MISSING_GROUP", 0))
            continue
        jars = extract_group(source, args.output / "jars" / group)
        status = run_d8(args.d8, args.android_jar, jars, args.output / "dex" / group)
        statuses.append((group, status, len(jars)))
    lines = ["configuration\tstatus\tjar_count"]
    lines.extend(f"{group}\t{status}\t{count}" for group, status, count in statuses)
    (args.output / "d8-groups.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    for row in statuses:
        print("\t".join(map(str, row)))
    return 0 if all(status.startswith("D8_OK") for _, status, _ in statuses) else 2

if __name__ == "__main__":
    raise SystemExit(main())
