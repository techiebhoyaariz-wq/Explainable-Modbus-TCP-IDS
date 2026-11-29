#!/usr/bin/env bash
# One-off setup. Installs the exact pinned packages from wheelhouse/ into vendor/
# (inside this project folder) WITHOUT using the internet, then runs the tests.
#
#   ./setup.sh            install if needed, then test
#   ./setup.sh --force    delete vendor/ and reinstall from scratch
#   ./setup.sh --download fresh clone without wheelhouse/: download the wheels once (internet)
#
# You only need this once per project copy. Because vendor/ is on the H-drive it is still
# there when you log into a different VDI. If a VDI can't use it, demo.sh rebuilds it
# automatically (offline) on that machine's local disk.

set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT" || exit 1
# shellcheck source=scripts/env.sh
source "$ROOT/scripts/env.sh"

step "Setting up" "$ROOT"
if [ "${1:-}" = "--force" ]; then rm -rf "$VENDOR_MAIN" "$VENDOR_CACHE"; ok "removed old package folders"; fi
if [ "${1:-}" = "--download" ]; then
    # Only for a fresh clone with no wheelhouse/: fetch the pinned wheels ONCE (needs internet).
    find_python || { fail "need Python $REQUIRED_PY"; exit 1; }
    tmpv=$(mktemp -d)
    "$PY" -m venv "$tmpv" || { fail "python3 -m venv failed"; exit 1; }
    "$tmpv/bin/pip" download --quiet --only-binary=:all: --dest "$WHEELS" -r "$LOCK" pip || { fail "download failed"; exit 1; }
    rm -rf "$tmpv"
    ok "downloaded $(ls "$WHEELS" | wc -l) wheels into wheelhouse/ (no internet needed from now on)"
fi
ensure_deps || exit 1
ok "python    $("$PY" -V 2>&1 | cut -d' ' -f2)  ($PY)"
ok "packages  $VENDOR"
PYTHONPATH="$VENDOR:$ROOT" "$PY" - <<'PY'
import importlib
for m in ("numpy", "pandas", "scapy", "sklearn", "pytest"):
    try:
        print(f"{'':14}{m:<9} {importlib.import_module(m).__version__}")
    except Exception as e:
        print(f"{'':14}{m:<9} not available ({e.__class__.__name__})")
PY
step "Testing" "parser, rules and evaluation"
"$PY" -m pytest -q -p no:cacheprovider tests || { fail "tests failed"; exit 1; }
step "Done" "next, once before a meeting: ./demo.sh prepare"
