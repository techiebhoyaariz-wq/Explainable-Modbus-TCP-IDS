# shellcheck shell=bash
# Shared setup for demo.sh and setup.sh. Do not run this file directly.
#
# What it does, in plain words:
#   1. finds a Python 3.12 on this machine (the VDI's own python3),
#   2. finds the project's libraries in a folder (vendor/) instead of a venv,
#   3. if they are missing or broken, rebuilds them from wheelhouse/ with NO internet.
#
# Why not a venv? A venv in ~/modbus-env lives on the local disk of one VDI and
# disappears when you get a different machine. vendor/ lives inside the project on
# the H-drive, so it follows you. It is just a folder of installed packages that
# Python finds through PYTHONPATH.

REQUIRED_PY="3.12"
LOCK="$ROOT/requirements-lock.txt"
WHEELS="$ROOT/wheelhouse"
VENDOR_MAIN="$ROOT/vendor"
# LOCAL = this VDI's own disk (fast, roomy, but gone when you get a different VDI).
LOCAL="${XDG_CACHE_HOME:-$HOME/.cache}/modbus-ids"
VENDOR_CACHE="$LOCAL/vendor-py312"
# Installed packages need about 400 MB. Only put them on the H-drive if there's room to spare.
MIN_FREE_MB="${MIN_FREE_MB:-1000}"
# shellcheck disable=SC2034  # used by demo.sh, which sources this file
FULL_PCAP_DEFAULT="$HOME/h-drive/Modbus Dataset/attack/compromised-ied/trust-scada-hmi/trust-scada-network-captures/veth3efd353-10.pcap"
# shellcheck disable=SC2034
EXPECTED_CONFIG_SHA="ec19d423083950bfe8f9c548a1d34cbe128c74a8998aec7668e8af6f9f90b4f4"

export PYTHONDONTWRITEBYTECODE=1      # don't litter the H-drive with __pycache__
export PIP_CONFIG_FILE=/dev/null      # ignore any personal pip settings
export PIP_DISABLE_PIP_VERSION_CHECK=1

# Output style: a right-aligned status word, then the message (like cargo or apt).
# Colour only when writing to a terminal, and never if NO_COLOR is set.
_c()   { if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then printf '\033[%sm%12s\033[0m' "$1" "$2"; else printf '%12s' "$2"; fi; }
say()  { printf '%14s%s\n' "" "$*"; }
ok()   { printf '%s  %s\n' "$(_c 32 ok)" "$*"; }
warn() { printf '%s  %s\n' "$(_c 33 warning)" "$*"; }
fail() { printf '%s  %s\n' "$(_c '1;31' error)" "$*" >&2; }
step() { local v="$1"; shift; printf '\n%s  %s\n' "$(_c '1;32' "$v")" "$*"; }
title(){ step "$@"; }

find_python() {
    # PYTHON=/path/to/python3.12 ./demo.sh  overrides the search.
    local c v
    for c in ${PYTHON:-} python3.12 python3; do
        [ -n "$c" ] || continue
        command -v "$c" >/dev/null 2>&1 || continue
        v=$("$c" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null) || continue
        if [ "$v" = "$REQUIRED_PY" ]; then PY=$(command -v "$c"); return 0; fi
    done
    return 1
}

# true if the core IDS libraries import from folder $1
core_ok() { PYTHONPATH="$1:$ROOT" "$PY" -c "import numpy, pandas, scapy.all" >/dev/null 2>&1; }
ml_ok()   { PYTHONPATH="$VENDOR:$ROOT" "$PY" -c "import sklearn" >/dev/null 2>&1; }

install_into() {
    # Offline install of every pinned package into folder $1, from wheelhouse/.
    local target="$1" pipwhl
    pipwhl=$(ls "$WHEELS"/pip-*.whl 2>/dev/null | head -n 1)
    if [ -z "$pipwhl" ]; then fail "wheelhouse/ has no pip wheel; it is incomplete."; return 1; fi
    rm -rf "$target.tmp"
    mkdir -p "$(dirname "$target")"
    say "Installing pinned packages into $target (offline, about 1 minute)..."
    if ! "$PY" "$pipwhl/pip" install --quiet --no-index --no-cache-dir \
            --find-links "$WHEELS" --target "$target.tmp" -r "$LOCK"; then
        rm -rf "$target.tmp"; return 1
    fi
    rm -rf "$target"; mv "$target.tmp" "$target"
}

ensure_deps() {
    # Sets VENDOR to a folder whose packages really import on this machine.
    if ! find_python; then
        fail "No Python $REQUIRED_PY found (python3 here is: $(python3 --version 2>&1))."
        say "The bundled packages are built for Python $REQUIRED_PY."
        say "Saved outputs still work:  ./demo.sh saved"
        return 1
    fi
    for VENDOR in "$VENDOR_MAIN" "$VENDOR_CACHE"; do
        if [ -d "$VENDOR" ] && core_ok "$VENDOR"; then export PYTHONPATH="$VENDOR:$ROOT"; return 0; fi
    done
    if [ ! -d "$WHEELS" ] || [ ! -f "$LOCK" ]; then
        fail "Packages are not installed and wheelhouse/ is missing, so I can't install offline."
        say "Copy wheelhouse/ into $ROOT and run ./setup.sh (or ./setup.sh --download with internet)."
        say "Saved outputs still work:  ./demo.sh saved"
        return 1
    fi
    say "Packages not found or not working on this machine; rebuilding them offline."
    # First choice: inside the project (persists on the H-drive), but only if there's room.
    local free_mb
    free_mb=$(df -Pm "$ROOT" 2>/dev/null | awk 'NR==2 {print $4}')
    if [ -n "$free_mb" ] && [ "$free_mb" -ge "$MIN_FREE_MB" ]; then
        if install_into "$VENDOR_MAIN" && core_ok "$VENDOR_MAIN"; then
            VENDOR="$VENDOR_MAIN"; export PYTHONPATH="$VENDOR:$ROOT"; return 0
        fi
        warn "Packages in the project folder did not import; using this VDI's local disk instead."
    else
        say "Only ${free_mb:-?} MB free on the project's drive: installing to this VDI's local disk"
        say "($VENDOR_CACHE). A new VDI repeats this automatically, offline."
    fi
    rm -rf "$VENDOR_MAIN.tmp"
    if install_into "$VENDOR_CACHE" && core_ok "$VENDOR_CACHE"; then
        VENDOR="$VENDOR_CACHE"; export PYTHONPATH="$VENDOR:$ROOT"; return 0
    fi
    fail "Could not install working packages from wheelhouse/."
    return 1
}

sha() { sha256sum "$1" 2>/dev/null | cut -c1-64; }
