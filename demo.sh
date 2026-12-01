#!/usr/bin/env bash
# runs the demo on a small slice of the compromised-IED capture
#
#   ./demo.sh             everything, in this order:
#   ./demo.sh check       is everything installed
#   ./demo.sh tests       automated tests
#   ./demo.sh parse       decode the demo capture
#   ./demo.sh detect      run all the rules on it
#   ./demo.sh alerts      replay the alerts in the console (q to close), then show a few in full
#   ./demo.sh suricata    write the Suricata rules (and run them if Suricata is installed)
#   ./demo.sh ml          re-run the Decision Tree experiment
#   ./demo.sh results     my saved E1/E2 results
#
#   ./demo.sh watch       only the alerts console
#   ./demo.sh saved       saved outputs only, no dataset needed
#   ./demo.sh prepare     once: cut the demo capture out of the full dataset capture

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT" || exit 1
source scripts/env.sh

DEMO_PCAP="$ROOT/demo/data/demo_slice.pcap"
CONFIG="$ROOT/config/frozen_config.json"
OUT="$ROOT/work/demo"
EXPECTED="$ROOT/demo/expected"
TOOL="$ROOT/modbus-ids"
FULL_PCAP="${FULL_PCAP:-$FULL_PCAP_DEFAULT}"


check() {
    step "Checking this machine"

    ensure_deps || return 1
    ok "python $("$PY" -V 2>&1 | cut -d' ' -f2), packages in $VENDOR"
    ml_ok || warn "scikit-learn missing, the Decision Tree step will show the saved result"

    if [ "$(sha "$CONFIG")" = "$EXPECTED_CONFIG_SHA" ]; then
        ok "frozen_config.json is unchanged"
    else
        warn "frozen_config.json has changed since my results"
    fi

    if [ -f "$DEMO_PCAP" ]; then
        ok "demo capture is there"
    else
        warn "no demo capture yet: run ./demo.sh prepare"
    fi
}

tests() {
    ensure_deps || exit 1
    step "Running the tests"
    "$PY" -m pytest -q -p no:cacheprovider tests
}

parse() {
    [ -f "$DEMO_PCAP" ] || { fail "no demo capture: run ./demo.sh prepare first"; exit 1; }
    step "Decoding demo/data/demo_slice.pcap"
    mkdir -p "$OUT"
    "$TOOL" extract "$DEMO_PCAP" "$OUT/demo" || exit 1

    # one of each kind of message so you can see what the parser gives
    echo
    "$PY" - "$OUT/demo_messages.csv" <<'EOF'
import csv, sys

rows = list(csv.DictReader(open(sys.argv[1])))

examples = [
    ("read", lambda r: r["direction"] == "request" and r["func_code"] in ("1", "2", "3", "4")),
    ("write", lambda r: r["direction"] == "request" and r["func_code"] in ("5", "6", "15", "16")),
    ("flagged", lambda r: r["flags"] != ""),
]

for kind, test in examples:
    r = next((x for x in rows if test(x)), None)
    if r:
        print(f"  {kind:<8} frame {r['frame']:>6}  {r['src']} -> {r['dst']}  FC{r['func_code']}"
              f"  address {r['address'] or '-'}  flags {r['flags'] or '-'}")
EOF
}

detect() {
    [ -f "$OUT/demo_messages.csv" ] || { fail "nothing decoded yet: run ./demo.sh parse"; exit 1; }
    step "Running every rule with the frozen thresholds"
    "$TOOL" detect "$OUT/demo" --config "$CONFIG" || exit 1

    # should be the same counts as when the demo capture was made
    if [ -f "$EXPECTED/alert_counts.json" ]; then
        "$PY" scripts/evidence.py check "$(cat work/runs/LATEST)" "$EXPECTED/alert_counts.json" > /dev/null \
            && ok "same alert counts as when I prepared the demo" \
            || warn "alert counts are different from when I prepared the demo"
    fi
}

alerts() {
    [ -f work/runs/LATEST ] || { fail "no alerts yet: run ./demo.sh parse and ./demo.sh detect"; exit 1; }

    if [ -t 0 ] && [ -t 1 ]; then
        step "Alerts console (space pauses, + and - change speed, q closes it)"
        sleep 2
        "$TOOL" watch latest
    else
        step "Alerts"
        "$TOOL" stream latest
    fi

    step "Full evidence for one alert of each Modbus rule"
    if [ $# -gt 0 ]; then
        "$TOOL" show latest "$@"
    else
        "$TOOL" show latest --rule MB-WRITE-001 MB-FLOOD-001 MB-LEN-001
    fi
}

suricata_rules() {
    step "Suricata rules from the same thresholds"
    "$TOOL" suricata-rules

    if ! command -v suricata > /dev/null 2>&1; then
        say "Suricata isn't installed here, so the rules are written but not run (see suricata/README.md)"
        return 0
    fi
    if [ ! -f "$FULL_PCAP" ]; then
        say "the full capture isn't on this machine, so the rules aren't run"
        return 0
    fi

    # whole capture, Suricata loses track of the connections in the cut-up demo slice
    out="$LOCAL/suricata"
    rm -rf "$out"
    mkdir -p "$out"
    TZ=UTC suricata -r "$FULL_PCAP" -S suricata/modbus-ids.rules -l "$out" -k none \
        --set app-layer.protocols.modbus.enabled=yes --set stream.reassembly.depth=0 > "$out/suricata.log" 2>&1 \
        || { fail "suricata failed, see $out/suricata.log"; return 1; }
    "$TOOL" stream "$out/eve.json"
}

ml() {
    step "Decision Tree experiment (provisional labels)"
    run="$LOCAL/ml_run"

    if ensure_deps > /dev/null 2>&1 && ml_ok; then
        rm -rf "$run"
        mkdir -p "$run"
        cp ml_experiments/test_run/modbus_records.csv "$run/"
        ( cd "$run" && "$PY" "$ROOT/ml_experiments/decision_tree_experiment.py" \
                    && "$PY" "$ROOT/ml_experiments/train_decision_tree.py" ) > "$run/output.txt" 2>&1 \
            || { fail "Decision Tree failed, see $run/output.txt"; return 1; }
        sed '/^$/d; s/^/  /' "$run/output.txt"

        if [ "$(sha "$run/ml_features.csv")" = "$(sha ml_experiments/test_run/ml_features.csv)" ]; then
            ok "same features as my saved run"
        else
            warn "features are different from my saved run"
        fi
    else
        warn "scikit-learn isn't installed, showing the saved rules instead"
        sed 's/^/  /' ml_experiments/results/decision_tree_rules.txt
    fi

    say "a window was labelled suspicious if it had 3 or more requests, so the tree just learns that"
    say "rule back. It shows the pipeline works, it isn't a tested attack detector."
}

results() {
    step "My E1/E2 results (saved in evidence/original_experiment/, not re-run here)"
    for cap in compromised_scada external; do
        python3 modbus_ids/show_results.py --metrics evidence/original_experiment/metrics.csv --capture "$cap"
    done
}

saved() {
    step "Alerts from the whole compromised-IED capture (saved)"
    "$TOOL" alerts evidence/ied10_full_run_alerts
    "$TOOL" show evidence/ied10_full_run_alerts/eve.json --rule MB-LEN-001 MB-WRITE-001
    results
}

prepare() {
    # cuts a small demo capture out of the full one, only needs doing once
    ensure_deps || exit 1
    [ -f "$FULL_PCAP" ] || { fail "can't find $FULL_PCAP (set FULL_PCAP=/path/to/the/pcap)"; exit 1; }
    full="$LOCAL/prepare"

    step "1. Full run on $(basename "$FULL_PCAP") (2-3 minutes)"
    if [ -f "$full/alerts/eve.json" ]; then
        ok "already done, using $full"
    else
        rm -rf "$full"
        mkdir -p "$full"
        "$TOOL" extract "$FULL_PCAP" "$full/ied10" > /dev/null || exit 1
        "$TOOL" detect "$full/ied10" --config "$CONFIG" --outdir "$full/alerts" > /dev/null || exit 1
    fi
    ok "alerts: $("$PY" scripts/evidence.py counts "$full/alerts" "$full/alert_counts.json")"

    # keep these in the repo so ./demo.sh saved works without the dataset
    rm -rf evidence/ied10_full_run_alerts
    mkdir -p evidence/ied10_full_run_alerts
    cp "$full"/alerts/*_raw.csv "$full"/alerts/fast.log "$full"/alerts/eve.json evidence/ied10_full_run_alerts/
    "$PY" scripts/evidence.py provenance evidence/ied10_full_run_alerts/PROVENANCE.md "$FULL_PCAP" "$CONFIG"

    step "2. Cutting a small demo capture around the real alerts"
    mkdir -p demo/data
    alert_files=()
    for f in "$full"/alerts/*_LEN_raw.csv "$full"/alerts/*_W0_raw.csv "$full"/alerts/*_W1_raw.csv \
             "$full"/alerts/*_L2_at_0.1s_raw.csv; do
        [ -f "$f" ] && alert_files+=("$f")
    done

    # cutting can split a message in half, which then looks like a length attack.
    # so every LEN and W0 alert in the slice has to be in the full run too, if not try wider windows
    good=0
    for pad in 5 7 11 13; do
        "$PY" scripts/make_demo_pcap.py "$FULL_PCAP" "$DEMO_PCAP" --alerts "${alert_files[@]}" --max-per-file 6 --pad "$pad" || exit 1
        parse > /dev/null 2>&1 && detect > /dev/null 2>&1 || { fail "demo run failed"; exit 1; }

        if "$PY" scripts/evidence.py compare "$(cat work/runs/LATEST)" "$full/alerts" LEN \
           && "$PY" scripts/evidence.py compare "$(cat work/runs/LATEST)" "$full/alerts" W0; then
            good=1
            break
        fi
        warn "the cut made an alert that isn't in the full run, trying a wider window"
    done
    [ "$good" = 1 ] && ok "every alert in the slice is also in the full run" \
                    || warn "couldn't get a clean cut, one alert may come from the edge of the cut"

    step "3. Saving what the demo should produce"
    rm -rf "$EXPECTED"
    mkdir -p "$EXPECTED"
    "$PY" scripts/evidence.py counts "$(cat work/runs/LATEST)" "$EXPECTED/alert_counts.json" > /dev/null
    "$PY" scripts/evidence.py provenance "$EXPECTED/PROVENANCE.md" "$DEMO_PCAP" "$FULL_PCAP" "$CONFIG"
    ok "demo/expected/alert_counts.json"

    "$TOOL" suricata-rules > /dev/null
    ok "suricata rules written"
}


case "${1:-all}" in
    all)      check && tests && parse && detect && alerts && suricata_rules && ml && results ;;
    check)    check ;;
    tests)    tests ;;
    parse)    parse ;;
    detect)   detect ;;
    alerts)   shift; alerts "$@" ;;
    watch)    "$TOOL" watch latest ;;
    suricata) suricata_rules ;;
    ml)       ml ;;
    results)  results ;;
    saved)    saved ;;
    prepare)  prepare ;;
    *)        sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
