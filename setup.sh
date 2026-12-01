#!/usr/bin/env bash
# installs the packages and runs the tests, only needed once
#
#   ./setup.sh              install from wheelhouse/ (no internet)
#   ./setup.sh --download   fresh clone with no wheelhouse/: download the packages first
#   ./setup.sh --force      delete the installed packages and install again

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT" || exit 1
source scripts/env.sh

if [ "$1" = "--force" ]; then
    rm -rf "$VENDOR_MAIN" "$VENDOR_CACHE"
fi

if [ "$1" = "--download" ]; then
    # pip on the VDI won't install into the system python, so download through a temporary venv
    find_python || { fail "need Python $REQUIRED_PY"; exit 1; }
    tmp=$(mktemp -d)
    "$PY" -m venv "$tmp" || exit 1
    step "Downloading packages into wheelhouse/"
    "$tmp/bin/pip" download --quiet --only-binary=:all: --dest "$WHEELS" -r "$LOCK" pip || { fail "download failed"; exit 1; }
    rm -rf "$tmp"
    ok "$(ls "$WHEELS" | wc -l) files downloaded"
fi

step "Installing"
ensure_deps || exit 1
ok "python $("$PY" -V 2>&1 | cut -d' ' -f2), packages in $VENDOR"

step "Running the tests"
"$PY" -m pytest -q -p no:cacheprovider tests || { fail "tests failed"; exit 1; }
