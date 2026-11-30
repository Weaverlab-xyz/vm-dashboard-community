#!/usr/bin/env bash
# Regenerate (or check) web_dashboard/requirements.lock, the hash-locked, fully resolved
# dependency set the Docker image installs.
#
#   scripts/ci/lock_requirements.sh           rewrite the lock; existing pins are kept
#                                             unless requirements.txt now forbids them
#   scripts/ci/lock_requirements.sh --upgrade re-resolve everything to the newest allowed
#   scripts/ci/lock_requirements.sh --check   exit 1 if the lock is out of sync with
#                                             requirements.txt (CI uses this)
#
# requirements.txt stays the human-edited source of truth (the load-bearing caps and the
# reasons for them live there); the lock only records what it resolves to. It is
# `--universal` (amd64 + arm64, any marker) and targets Python 3.12, the image's
# interpreter, so it is the same file whatever machine generates it.
set -euo pipefail
cd "$(dirname "$0")/../.."

UV_VERSION=0.13.10
if ! command -v uv >/dev/null 2>&1; then
    python -m pip install --quiet "uv==${UV_VERSION}"
fi

compile() {
    uv pip compile web_dashboard/requirements.txt --universal --python-version 3.12 \
        --generate-hashes --no-header "$@"
}

case "${1:-}" in
    --check)
        tmp=$(mktemp)
        trap 'rm -f "$tmp"' EXIT
        cp web_dashboard/requirements.lock "$tmp"
        # Compiling onto a copy of the lock keeps its pins as preferences, so this only
        # differs when requirements.txt changed in a way the lock does not satisfy.
        compile -o "$tmp" >/dev/null
        if ! diff -u web_dashboard/requirements.lock "$tmp"; then
            echo "::error::web_dashboard/requirements.lock is out of sync with requirements.txt; run scripts/ci/lock_requirements.sh and commit the result."
            exit 1
        fi
        echo "requirements.lock is in sync with requirements.txt"
        ;;
    --upgrade)
        compile --upgrade -o web_dashboard/requirements.lock
        ;;
    "")
        compile -o web_dashboard/requirements.lock
        ;;
    *)
        echo "usage: $0 [--check|--upgrade]" >&2
        exit 2
        ;;
esac
