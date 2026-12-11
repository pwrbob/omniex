#!/usr/bin/env bash
# Run one cargo-fuzz target with the project's resource limits.
#
# Usage: scripts/fuzz.sh TARGET [SECONDS]
#
# Targets: probe_all, extract_by_type, parse_hash. SECONDS defaults to 60.
#
# The grown corpus lives in fuzz/corpus/TARGET; seeds are regenerated from the
# test fixtures into fuzz/seeds/TARGET and read alongside it. Crashes, OOMs,
# and timeouts are written to fuzz/artifacts/TARGET.
#
# Environment:
#   OMNIEX_FUZZ_TOOLCHAIN  nightly toolchain (default: the CI pin below)
#   OMNIEX_FUZZ_MINIMIZE   1 to minimize the corpus after the run
#   OMNIEX_FUZZ_ARGS       extra libFuzzer arguments
#
# The limits make the bug classes fuzzing is for fail loudly: one allocation
# above 512 MiB, more than 2 GiB resident, or 10 s on one input is a crash.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target="${1:?usage: scripts/fuzz.sh TARGET [SECONDS]}"
seconds="${2:-60}"
toolchain="${OMNIEX_FUZZ_TOOLCHAIN:-nightly-2026-12-01}"

case "$target" in
    probe_all | extract_by_type | parse_hash) ;;
    *)
        echo "fuzz: unknown target $target" >&2
        exit 2
        ;;
esac

limits=(-rss_limit_mb=2048 -malloc_limit_mb=512 -timeout=10)

"$root/scripts/fuzz-corpus.sh" "$root/fuzz/seeds" >/dev/null
mkdir -p "$root/fuzz/corpus/$target" "$root/fuzz/artifacts/$target"

cd "$root/fuzz"
# shellcheck disable=SC2086
cargo "+$toolchain" fuzz run "$target" \
    "corpus/$target" "seeds/$target" -- \
    "${limits[@]}" -max_total_time="$seconds" -print_final_stats=1 \
    ${OMNIEX_FUZZ_ARGS:-}

if [[ "${OMNIEX_FUZZ_MINIMIZE:-0}" == 1 ]]; then
    cargo "+$toolchain" fuzz cmin "$target" "corpus/$target" -- "${limits[@]}"
fi
