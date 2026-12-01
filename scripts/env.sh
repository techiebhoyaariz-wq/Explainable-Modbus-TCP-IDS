# shared bits for setup.sh, demo.sh and reproduce.sh (they source this file)
#
# I don't use a venv because the VDIs don't keep it, every login can be a different machine.
# Instead the packages get installed into vendor/ inside the project from the wheel files in
# wheelhouse/, no internet needed. If vendor/ doesn't work on a machine it gets rebuilt on
# that machine's own disk (~/.cache/modbus-ids).

REQUIRED_PY="3.12"
LOCK="$ROOT/requirements-lock.txt"
WHEELS="$ROOT/wheelhouse"
VENDOR_MAIN="$ROOT/vendor"
LOCAL="${XDG_CACHE_HOME:-$HOME/.cache}/modbus-ids"
VENDOR_CACHE="$LOCAL/vendor-py312"
MIN_FREE_MB="${MIN_FREE_MB:-1000}"      # packages are about 400 MB, my H-drive is nearly full

FULL_PCAP_DEFAULT="$HOME/h-drive/Modbus Dataset/attack/compromised-ied/trust-scada-hmi/trust-scada-network-captures/veth3efd353-10.pcap"
EXPECTED_CONFIG_SHA="ec19d423083950bfe8f9c548a1d34cbe128c74a8998aec7668e8af6f9f90b4f4"

export PYTHONDONTWRITEBYTECODE=1        # no __pycache__ folders on the H-drive
export PIP_DISABLE_PIP_VERSION_CHECK=1


# coloured messages, only when it's a terminal
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RED=$'\033[31m'; BOLD=$'\033[1m'; RESET=$'\033[0m'
else
    GREEN=""; YELLOW=""; RED=""; BOLD=""; RESET=""
fi

step() { echo; echo "${BOLD}$*${RESET}"; }
ok()   { echo "  ${GREEN}ok${RESET}  $*"; }
warn() { echo "  ${YELLOW}warning${RESET}  $*"; }
fail() { echo "  ${RED}error${RESET}  $*" >&2; }
say()  { echo "      $*"; }

sha() { sha256sum "$1" 2>/dev/null | cut -c1-64; }


find_python() {
    # PYTHON=/path/to/python3.12 can be used to pick one
    for c in ${PYTHON:-} python3.12 python3; do
        command -v "$c" >/dev/null 2>&1 || continue
        v=$("$c" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null)
        if [ "$v" = "$REQUIRED_PY" ]; then
            PY=$(command -v "$c")
            return 0
        fi
    done
    return 1
}

packages_work() {
    PYTHONPATH="$1:$ROOT" "$PY" -c "import numpy, pandas, scapy.all" >/dev/null 2>&1
}

ml_ok() {
    PYTHONPATH="$VENDOR:$ROOT" "$PY" -c "import sklearn" >/dev/null 2>&1
}

install_into() {
    # installs every package in requirements-lock.txt into folder $1, from wheelhouse/ only
    pipwhl=$(ls "$WHEELS"/pip-*.whl 2>/dev/null | head -n 1)
    if [ -z "$pipwhl" ]; then
        fail "wheelhouse/ is incomplete (no pip wheel)"
        return 1
    fi

    say "installing packages into $1 (offline, about a minute)"
    rm -rf "$1.tmp"
    mkdir -p "$(dirname "$1")"
    "$PY" "$pipwhl/pip" install --quiet --no-index --no-cache-dir \
        --find-links "$WHEELS" --target "$1.tmp" -r "$LOCK" || { rm -rf "$1.tmp"; return 1; }
    rm -rf "$1"
    mv "$1.tmp" "$1"
}

ensure_deps() {
    # sets PY and VENDOR, installing the packages first if they aren't working
    if ! find_python; then
        fail "need Python $REQUIRED_PY (python3 here is $(python3 --version 2>&1))"
        return 1
    fi

    for VENDOR in "$VENDOR_MAIN" "$VENDOR_CACHE"; do
        if [ -d "$VENDOR" ] && packages_work "$VENDOR"; then
            export PYTHONPATH="$VENDOR:$ROOT"
            return 0
        fi
    done

    if [ ! -d "$WHEELS" ]; then
        fail "packages aren't installed and there's no wheelhouse/ folder: run ./setup.sh --download"
        return 1
    fi

    # inside the project if there's space, otherwise this machine's own disk
    free_mb=$(df -Pm "$ROOT" 2>/dev/null | awk 'NR==2 {print $4}')
    if [ -n "$free_mb" ] && [ "$free_mb" -ge "$MIN_FREE_MB" ]; then
        VENDOR="$VENDOR_MAIN"
    else
        VENDOR="$VENDOR_CACHE"
    fi

    if install_into "$VENDOR" && packages_work "$VENDOR"; then
        export PYTHONPATH="$VENDOR:$ROOT"
        return 0
    fi

    fail "couldn't install the packages from wheelhouse/"
    return 1
}
