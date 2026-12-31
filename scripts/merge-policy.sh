#!/usr/bin/env bash
# Decide whether a pull request may merge without a human looking at it.
#
# Usage:
#   CHANGED_FILES=N LABELS='["bug"]' [CHANGED_PATHS=...] scripts/merge-policy.sh
#
# LABELS is a JSON array of label names. CHANGED_PATHS lists the changed files,
# one a line; the default is the difference between the checked-out merge commit
# and its first parent, which is the base branch. The check fails when
#   - the pull request has the label `needs-human` or `do-not-merge`, or
#   - it changes more than MAX_FILES files (default 100) and does not have
#     the label `large-change-ok`, or
#   - it changes the registry rules or their exceptions and does not have the
#     label `registry-exception-ok`.
set -euo pipefail

files="${CHANGED_FILES:?CHANGED_FILES is not set}"
labels="${LABELS:?LABELS is not set}"
max="${MAX_FILES:-100}"

paths="${CHANGED_PATHS-$(git diff --name-only --no-renames HEAD^1 HEAD)}"

if [[ ! "$files" =~ ^[0-9]+$ ]]; then
    echo "CHANGED_FILES is not a number: $files" >&2
    exit 2
fi
if ! jq -e 'type == "array"' <<<"$labels" >/dev/null 2>&1; then
    echo "LABELS is not a JSON array" >&2
    exit 2
fi

has_label() {
    jq -e --arg name "$1" 'index($name) != null' <<<"$labels" >/dev/null
}

failed=0
for label in needs-human do-not-merge; do
    if has_label "$label"; then
        echo "blocked by the label '$label'"
        failed=1
    fi
done
if ((files > max)) && ! has_label large-change-ok; then
    echo "$files files changed, more than $max: review it, then add the label 'large-change-ok'"
    failed=1
fi
if grep -Eqx 'tests/registry_(exceptions\.toml|rules\.rs)' <<<"$paths" &&
    ! has_label registry-exception-ok; then
    echo "the registry rules or their exceptions changed: read the reasons, then add the label 'registry-exception-ok'"
    failed=1
fi

if ((failed)); then
    exit 1
fi
echo "no merge policy applies ($files files changed)"
