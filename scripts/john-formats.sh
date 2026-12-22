#!/usr/bin/env bash
# Regenerate the John format lists that tests/coverage.rs measures the
# registry against, from the pinned John jumbo build.
#
#   tests/fixtures/john/formats/cpu.txt     `john --list=formats` of the build
#   tests/fixtures/john/formats/opencl.txt  OpenCL labels from its sources,
#                                           which the build does not compile
#
# Run it after changing the pinned commit in scripts/build-john.sh.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
john="$("$root/scripts/build-john.sh" | tail -n 1)"
src="$(dirname "$(dirname "$john")")/src"
out="$root/tests/fixtures/john/formats"
mkdir -p "$out"

"$john" --list=formats | tr ',' '\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' \
    | grep -v '^$' > "$out/cpu.txt"

grep -ho '#define[[:space:]]*FORMAT_LABEL[[:space:]]*"[^"]*"' \
    "$src"/opencl_*_fmt_plug.c "$src"/opencl_*.h \
    | sed 's/.*"\(.*\)"/\1/' | LC_ALL=C sort -u > "$out/opencl.txt"

echo "$(wc -l < "$out/cpu.txt") CPU and $(wc -l < "$out/opencl.txt") OpenCL formats in $out"
