#!/usr/bin/env bash
# Generate fuzzing seed corpora from the committed test fixtures.
#
# Usage: scripts/fuzz-corpus.sh [OUTPUT_DIR]
#
# Writes one directory per fuzz target under OUTPUT_DIR (default fuzz/seeds):
#
#   probe_all/        every fixture artifact and companion, as-is
#   extract_by_type/  `<slug>\n<artifact>` for every fixture case
#   parse_hash/       every hash literal in tests/common/mod.rs and every
#                     hashcat or John line in a fixture manifest
#
# The seeds are derived data and are not committed. CI regenerates them on
# every run and keeps the grown corpus in its cache instead.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$root/fuzz/seeds}"

rm -rf "$out"
mkdir -p "$out/probe_all" "$out/extract_by_type" "$out/parse_hash"

python3 -I - "$root" "$out" <<'PY'
import hashlib
import pathlib
import re
import sys
import tomllib

root = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
fixtures = root / "tests" / "fixtures" / "artifacts"
skip_suffixes = (".hash", ".toml", ".sh", ".py", ".md")


def write(target: str, data: bytes) -> None:
    name = hashlib.sha1(data).hexdigest()
    (out / target / name).write_bytes(data)


def cases(manifest: dict) -> list[dict]:
    return manifest.get("case") or [manifest]


hashes: set[str] = set()

for directory in sorted(path for path in fixtures.iterdir() if path.is_dir()):
    manifest_path = directory / "manifest.toml"
    if not manifest_path.is_file():
        continue
    manifest = tomllib.loads(manifest_path.read_text())
    slugs = {directory.name}
    if isinstance(manifest.get("type"), str):
        slugs.add(manifest["type"])

    artifacts: list[str] = []
    for case in cases(manifest):
        for tool in ("hashcat", "john"):
            value = case.get(tool, manifest.get(tool))
            if isinstance(value, str):
                hashes.update(line for line in value.splitlines() if line and line != "-")
        if isinstance(case.get("artifact"), str):
            artifacts.append(case["artifact"])
            artifacts.extend(
                name for name in (case.get("companions") or {}).values() if isinstance(name, str)
            )
    if not artifacts:
        artifacts = [
            path.name
            for path in directory.iterdir()
            if path.is_file() and not path.name.endswith(skip_suffixes)
        ]

    for name in sorted(set(artifacts)):
        path = directory / name
        if not path.is_file():
            continue
        data = path.read_bytes()
        write("probe_all", data)
        for slug in sorted(slugs):
            write("extract_by_type", slug.encode() + b"\n" + data)

vectors = (root / "tests" / "common" / "mod.rs").read_text()
literal = r'"((?:[^"\\]|\\.)*)"'
for match in re.finditer(r"(?:hc|hc_binary|john)!\(\s*(?:\d+|" + literal + r")\s*,\s*" + literal, vectors):
    text = re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), match.group(2))
    if text:
        hashes.add(text)

for text in sorted(hashes):
    write("parse_hash", text.encode())

summary = ", ".join(
    f"{sum(1 for _ in (out / target).iterdir())} {target}"
    for target in ("probe_all", "extract_by_type", "parse_hash")
)
print(f"fuzz-corpus: {summary} seeds in {out}")
PY
