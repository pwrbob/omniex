#!/usr/bin/env bash
# Install apt packages for CI, retrying through transient mirror failures.
#
# GitHub's hosted runners point apt at azure.archive.ubuntu.com, and Azure
# instability has failed CI jobs several times: the mirror stops resolving or
# answering for minutes, so retrying the same host fails every attempt. After
# the first failure the script switches the runner to the canonical Ubuntu
# archive (CI_DEPS_FALLBACK_MIRROR) and retries there. Packages and versions
# are the same on both mirrors, so what ends up installed does not change.
#
# The caller supplies the package list:
#
#   scripts/ci-deps.sh build-essential libssl-dev
set -euo pipefail

if [[ $# -eq 0 ]]; then
    echo "usage: scripts/ci-deps.sh PACKAGE..." >&2
    exit 2
fi

# SUDO_CMD overrides the privilege wrapper, which lets the retry loop run in a
# container or under a test double.
runner=()
if [[ -n "${SUDO_CMD:-}" ]]; then
    read -r -a runner <<<"$SUDO_CMD"
elif [[ "$(id -u)" -ne 0 ]]; then
    runner=(sudo)
fi

apt() {
    "${runner[@]}" env DEBIAN_FRONTEND=noninteractive apt-get \
        -o Acquire::Retries=3 \
        -o Acquire::http::Timeout=20 \
        -o Acquire::https::Timeout=20 \
        "$@"
}

azure_mirror="azure.archive.ubuntu.com"
fallback_mirror="${CI_DEPS_FALLBACK_MIRROR:-archive.ubuntu.com}"

# Rewrites the Azure mirror host in the runner's apt sources. Ubuntu 24.04
# keeps them in deb822 form; older images use sources.list.
use_fallback_mirror() {
    local sources switched=0
    for sources in /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list; do
        if [[ -f "$sources" ]] && grep -q "$azure_mirror" "$sources"; then
            "${runner[@]}" sed -i "s/${azure_mirror//./\\.}/${fallback_mirror}/g" "$sources"
            switched=1
        fi
    done
    if ((switched)); then
        echo "switched apt from ${azure_mirror} to ${fallback_mirror}" >&2
    fi
}

attempts="${CI_DEPS_ATTEMPTS:-4}"
delay="${CI_DEPS_DELAY:-10}"
for ((attempt = 1; attempt <= attempts; attempt++)); do
    if apt update && apt install -y "$@"; then
        exit 0
    fi
    if ((attempt == attempts)); then
        echo "apt-get failed after ${attempts} attempts" >&2
        exit 1
    fi
    if ((attempt == 1)); then
        use_fallback_mirror
    fi
    echo "apt-get attempt ${attempt} failed; retrying in ${delay}s" >&2
    sleep "$delay"
    delay=$((delay * 2))
done
