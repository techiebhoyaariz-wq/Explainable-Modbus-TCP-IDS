#!/usr/bin/env bash
# Modbus/TCP IDS: demonstration. Works from any folder.
#
#   ./demo.sh            everything below, in order (about 1 minute)
#   ./demo.sh check      is this machine ready?
#   ./demo.sh tests      automated tests
#   ./demo.sh parse      decode the demo capture (live)
#   ./demo.sh detect     run every rule on it (live)
#   ./demo.sh alerts     full-screen console replaying the capture (q to close), then full
#                        evidence for the key ones (./demo.sh alerts 3 7  shows #3 and #7)
#   ./demo.sh watch      just the full-screen console (SPEED=10 ./demo.sh watch: faster)
#   ./demo.sh suricata   the same calibration as Suricata rules (runs them if Suricata is installed)
#   ./demo.sh ml         re-run the Decision Tree feasibility experiment (live)
#   ./demo.sh results    the original E1/E2 results (saved, not re-run)
#   ./demo.sh saved      saved outputs only; needs nothing but plain python3
#   ./demo.sh full       parse + detect the whole compromised-IED capture (2-3 min)
#   ./demo.sh prepare    one-off, before a meeting: build the demo capture and evidence
#
# The tool itself is ./modbus-ids (see ./modbus-ids --help); this script just runs it
# in a sensible order on a small capture.

set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT" || exit 1
# shellcheck source=scripts/env.sh
source "$ROOT/scripts/env.sh"

DEMO_PCAP="${DEMO_PCAP:-$ROOT/demo/data/demo_slice.pcap}"
CONFIG="$ROOT/config/frozen_config.json"
OUT="$ROOT/work/demo"                 # live outputs (small, not committed)
EXPECTED="$ROOT/demo/expected"        # what a live run should produce (committed)
TOOL="$ROOT/modbus-ids"

need_deps() { ensure_deps || exit 1; }
need_file() { [ -f "$1" ] || { fail "$2"; exit 1; }; }
rel() { printf '%s' "${1#"$ROOT"/}"; }

# ---------------------------------------------------------------- steps
step_check() {
    step "Checking" "environment on $(hostname)"
    local problems=0
    if find_python; then ok "python $("$PY" -V 2>&1 | cut -d' ' -f2)  ($PY)"
    else fail "no Python $REQUIRED_PY (python3 is $(python3 -V 2>&1))"; problems=1; fi
    if [ "$problems" = 0 ] && ensure_deps; then
        ok "packages  pandas, numpy, scapy  ($VENDOR)"
        if ml_ok; then ok "packages  scikit-learn"
        else warn "scikit-learn missing: Decision Tree will show saved results"; fi
    else problems=1; fi
    local f missing=""
    for f in run.py modbus_ids/extract.py modbus_ids/rules.py modbus_ids/evaluate.py; do
        [ -f "$f" ] || missing="$missing $f"
    done
    [ -z "$missing" ] && ok "source    run.py, modbus_ids/" || { fail "missing:$missing"; problems=1; }
    if [ -f "$CONFIG" ]; then
        if [ "$(sha "$CONFIG")" = "$EXPECTED_CONFIG_SHA" ]; then ok "config    frozen_config.json sha256=ec19d423 (verified)"
        else warn "config    frozen_config.json sha256=$(sha "$CONFIG" | cut -c1-8) differs from the verified run"; fi
    else fail "missing config/frozen_config.json"; problems=1; fi
    [ -f "$DEMO_PCAP" ] && ok "data      $(rel "$DEMO_PCAP") ($(du -h "$DEMO_PCAP" | cut -f1))" \
        || warn "data      no demo capture yet: run ./demo.sh prepare"
    [ -f "$EXPECTED/alert_counts.json" ] && ok "data      expected alert counts" \
        || warn "data      no expected alert counts yet: run ./demo.sh prepare"
    [ -d evidence/original_experiment ] && ok "evidence  E1/E2 results, alert samples, figures" \
        || warn "evidence  not collected yet: run ./demo.sh prepare"
    [ -f ml_experiments/results/DECISION_TREE_RESULTS.md ] && ok "evidence  Decision Tree results" \
        || warn "evidence  no Decision Tree results yet: run ./demo.sh prepare"
    [ "$problems" = 0 ] && ok "ready" || { fail "not ready: fix the errors above"; return 1; }
}

step_tests() {
    need_deps
    step "Testing" "parser, rules and evaluation (known-answer tests)"
    "$PY" -m pytest -q -p no:cacheprovider tests
}

step_parse() {
    need_deps
    need_file "$DEMO_PCAP" "no demo capture at $(rel "$DEMO_PCAP"): run ./demo.sh prepare"
    step "Parsing" "$(rel "$DEMO_PCAP")  (cut from a real CICModbusDataset2023 capture)"
    mkdir -p "$OUT"
    "$TOOL" extract "$DEMO_PCAP" "$OUT/demo" || exit 1
    say "sample of work/demo/demo_messages.csv:"
    "$PY" - "$OUT/demo_messages.csv" <<'PY'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1], newline="")))
tests = [("read", lambda r: r["direction"] == "request" and r["func_code"] in ("1", "2", "3", "4")),
         ("write", lambda r: r["direction"] == "request" and r["func_code"] in ("5", "6", "15", "16")),
         ("stacked", lambda r: r.get("msg_in_segment", "0") not in ("", "0")),
         ("flagged", lambda r: r["flags"] != "")]
print(f"{'':14}{'KIND':<8} {'FRAME':>6}  {'TIME (UTC)':<26} {'FLOW':<31} {'DIR':<8} FC  ADDR  QTY/VAL  LEN  FLAGS")
for kind, t in tests:
    r = next((x for x in rows if t(x)), None)
    if r:
        qv = r.get("quantity") or r.get("value") or "-"
        print(f"{'':14}{kind:<8} {r['frame']:>6}  {r['ts_utc']:<26} {r['src'] + ' -> ' + r['dst']:<31} "
              f"{r['direction']:<8} {r['func_code']:<3} {r.get('address') or '-':<5} {qv:<8} {r['mbap_len']:<4} {r['flags'] or '-'}")
PY
}

step_detect() {
    need_deps
    need_file "$OUT/demo_messages.csv" "nothing parsed yet: run ./demo.sh parse"
    step "Detecting" "all rules, frozen thresholds (live run, saved under work/runs/)"
    "$TOOL" detect "$OUT/demo" --config "$CONFIG" --limit 0 || exit 1
    local run; run="$(cat "$ROOT/work/runs/LATEST")"
    if [ -f "$EXPECTED/alert_counts.json" ]; then
        "$PY" scripts/evidence.py check "$run" "$EXPECTED/alert_counts.json" >/dev/null \
            && ok "same alert counts as the prepared run ($(rel "$EXPECTED")/alert_counts.json)" \
            || warn "alert counts differ from the prepared run: $("$PY" scripts/evidence.py check "$run" "$EXPECTED/alert_counts.json" | tr -s ' ' | tr '\n' ';')"
    fi
}

step_alerts() {
    [ -f "$ROOT/work/runs/LATEST" ] || { fail "no live run yet: run ./demo.sh parse, then ./demo.sh detect"; exit 1; }
    if [ -t 0 ] && [ -t 1 ] && [ -z "${NO_TUI:-}" ]; then
        step "Alerts" "full-screen console replaying the capture ($(rel "$(cat "$ROOT/work/runs/LATEST")"))"
        say "space pauses, + / - change speed, q closes it and carries on with the demo"
        sleep "${TUI_PAUSE:-2}"
        "$TOOL" watch latest --speed "${SPEED:-5}" || exit 1
    else    # not an interactive terminal (or NO_TUI=1): one line per alert instead
        step "Alerts" "replayed oldest first, as an analyst would see them arrive ($(rel "$(cat "$ROOT/work/runs/LATEST")"))"
        "$TOOL" stream latest --delay "${DELAY:-0.25}" || exit 1
    fi
    step "Triage" "full evidence for the first alert of each Modbus-aware rule"
    if [ $# -gt 0 ]; then "$TOOL" show latest "$@"
    else "$TOOL" show latest --rule MB-WRITE-001 MB-FLOOD-001 MB-LEN-001; fi
    say "saved: $(rel "$(cat "$ROOT/work/runs/LATEST")")/{fast.log,eve.json,run.json}; all runs: work/logs/eve.json"
}

step_suricata() {
    step "Suricata" "same calibration as a Suricata ruleset (suricata/)"
    python3 scripts/make_suricata_rules.py "$CONFIG" "$ROOT/suricata" | sed 's/^/              /'
    if ! command -v suricata >/dev/null 2>&1; then
        say "Suricata is not installed on this machine, so the rules are generated but not run here."
        say "How they were tested, and how to run them: suricata/README.md"
        return 0
    fi
    # Suricata gets the whole capture: the demo file is cut into pieces, and Suricata's Modbus
    # parser (rightly) stops at the gaps between them. Suricata reads a full capture in seconds.
    local pcap="${FULL_PCAP:-$FULL_PCAP_DEFAULT}"
    if [ ! -f "$pcap" ]; then
        say "the dataset capture isn't on this machine ($pcap), so the rules are generated but not run."
        return 0
    fi
    say "running on $(basename "$pcap") (whole capture)"
    local out="$LOCAL/suricata"; rm -rf "$out"; mkdir -p "$out"
    TZ=UTC suricata -r "$pcap" -S "$ROOT/suricata/modbus-ids.rules" -l "$out" -k none \
        --set app-layer.protocols.modbus.enabled=yes --set stream.reassembly.depth=0 >"$out/suricata.log" 2>&1 \
        || { fail "suricata failed; see $out/suricata.log"; return 1; }
    ok "$(suricata -V 2>&1 | head -1)"
    "$TOOL" stream "$out/eve.json" --delay "${DELAY:-0.25}"
}

step_ml() {
    step "Training" "Decision Tree feasibility experiment (provisional labels)"
    local recs="$ROOT/ml_experiments/test_run/modbus_records.csv" run="$LOCAL/ml_run"
    if ensure_deps >/dev/null 2>&1 && ml_ok && [ -f "$recs" ] && [ -f ml_experiments/train_decision_tree.py ]; then
        rm -rf "$run"; mkdir -p "$run"; cp "$recs" "$run/"
        ( cd "$run" && "$PY" "$ROOT/ml_experiments/decision_tree_experiment.py" \
            && "$PY" "$ROOT/ml_experiments/train_decision_tree.py" ) > "$run/train_output.txt" 2>&1
        [ $? = 0 ] || { fail "Decision Tree run failed; see $run/train_output.txt"; return 1; }
        grep -v '^Done!' "$run/train_output.txt" | sed '/^$/d; s/^/              /'
        if [ -f ml_experiments/test_run/ml_features.csv ]; then
            [ "$(sha "$run/ml_features.csv")" = "$(sha ml_experiments/test_run/ml_features.csv)" ] \
                && ok "features identical to the saved ml_experiments/test_run/ml_features.csv" \
                || warn "regenerated features differ from the saved copy"
        fi
    else
        warn "cannot run live here; saved result from ml_experiments/results/DECISION_TREE_RESULTS.md:"
        sed -n '/^## Learned rules/,/^## Inputs/p' ml_experiments/results/DECISION_TREE_RESULTS.md 2>/dev/null \
            | grep -v '^#\|^```' | sed '/^$/d; s/^/              /'
    fi
    say "labels: window = suspicious if request_count >= 3, so the tree re-learns that rule;"
    say "this checks the pipeline, it is not a validated attack detector."
}

step_results() {
    step "Results" "original E1/E2 experiment (saved, not re-run; evidence/original_experiment/)"
    local ev="$ROOT/evidence/original_experiment"
    [ -f "$ev/metrics.csv" ] || { warn "no evidence/original_experiment/metrics.csv: run ./demo.sh prepare"; return 0; }
    for cap in compromised_scada external; do
        python3 modbus_ids/show_results.py --metrics "$ev/metrics.csv" --capture "$cap" 2>/dev/null || true
    done
    if ls "$ev"/alert_samples/*_raw.csv >/dev/null 2>&1; then
        step "Alerts" "samples from the original run (saved; sources in evidence/original_experiment/SOURCES.md)"
        "$TOOL" alerts "$ev/alert_samples" --format detail --rule L2 W1 --limit 1
    fi
}

step_saved() {
    step "Saved" "outputs only; nothing below is computed now"
    if [ -d evidence/ied10_full_run_alerts ]; then
        step "Alerts" "whole compromised-IED capture (saved; evidence/ied10_full_run_alerts/PROVENANCE.md)"
        "$TOOL" alerts evidence/ied10_full_run_alerts --format table --limit 0
        "$TOOL" stream evidence/ied10_full_run_alerts/eve.json --min-severity medium
        "$TOOL" show evidence/ied10_full_run_alerts/eve.json --rule MB-LEN-001 MB-WRITE-001
    fi
    if [ -f ml_experiments/results/DECISION_TREE_RESULTS.md ]; then
        step "Training" "Decision Tree (saved; ml_experiments/results/DECISION_TREE_RESULTS.md)"
        sed -n '/^## Output/,/^## Learned/p' ml_experiments/results/DECISION_TREE_RESULTS.md \
            | grep -v '^#\|^```\|^Done!' | sed '/^$/d; s/^/              /'
    fi
    step_results
}

step_full() {
    need_deps
    local pcap="${FULL_PCAP:-$FULL_PCAP_DEFAULT}" out="$LOCAL/full"   # ~80 MB: local disk, not H-drive
    need_file "$pcap" "capture not found: $pcap  (set FULL_PCAP=/path/to/file.pcap)"
    step "Parsing" "$(basename "$pcap")  (whole capture, 2-3 minutes)"
    rm -rf "$out"; mkdir -p "$out"
    "$TOOL" extract "$pcap" "$out/ied10" || exit 1
    step "Detecting" "all rules, frozen thresholds"
    "$TOOL" detect "$out/ied10" --config "$CONFIG" --outdir "$out/alerts" || exit 1
}

step_prepare() {
    need_deps
    local pcap="${FULL_PCAP:-$FULL_PCAP_DEFAULT}" full="$LOCAL/prepare"   # ~80 MB: local disk, not H-drive
    need_file "$pcap" "capture not found: $pcap  (set FULL_PCAP=/path/to/file.pcap)"
    need_file "$CONFIG" "missing config/frozen_config.json"

    step "Preparing" "1/5 full run on $(basename "$pcap") (2-3 minutes, once)"
    if [ -f "$full/done" ] && [ -f "$full/alerts/fast.log" ]; then ok "reusing the full run in $full"
    else
        rm -rf "$full"; mkdir -p "$full"
        "$TOOL" -q extract "$pcap" "$full/ied10" || exit 1
        "$TOOL" -q detect "$full/ied10" --config "$CONFIG" --outdir "$full/alerts" || exit 1
        touch "$full/done"
    fi
    "$PY" scripts/evidence.py counts "$full/alerts" "$full/alert_counts.json" >/dev/null
    ok "full-capture alerts: $(tr -d '\n "{}' < "$full/alert_counts.json")"
    rm -rf evidence/ied10_full_run_alerts; mkdir -p evidence/ied10_full_run_alerts
    cp "$full"/alerts/*_raw.csv "$full"/alerts/fast.log "$full"/alerts/eve.json evidence/ied10_full_run_alerts/
    "$PY" scripts/evidence.py provenance evidence/ied10_full_run_alerts/PROVENANCE.md \
        "$pcap" "$CONFIG" modbus_ids/extract.py modbus_ids/rules.py

    step "Preparing" "2/5 cut a small demo capture around the real alerts"
    mkdir -p "$(dirname "$DEMO_PCAP")"
    local srcs=() f
    for f in "$full"/alerts/*_LEN_raw.csv "$full"/alerts/*_W0_raw.csv "$full"/alerts/*_W1_raw.csv \
             "$full"/alerts/*_L2_at_0.1s_raw.csv; do [ -f "$f" ] && srcs+=("$f"); done
    # A cut can split a message at a window edge and look like a length attack, so every
    # LEN/W0 alert in the cut must also be in the full run; otherwise retry with wider windows.
    local pad clean=0
    for pad in 5 7 11 13; do
        "$PY" scripts/make_demo_pcap.py "$pcap" "$DEMO_PCAP" --alerts "${srcs[@]}" --max-per-file 6 --pad "$pad" \
            | sed 's/^/              /' || exit 1
        step_parse >/dev/null 2>&1 && step_detect >/dev/null 2>&1 || { fail "demo run failed"; exit 1; }
        local cut; cut="$(cat "$ROOT/work/runs/LATEST")"
        if "$PY" scripts/evidence.py compare "$cut" "$full/alerts" LEN | sed 's/^ */              /' \
           && "$PY" scripts/evidence.py compare "$cut" "$full/alerts" W0 | sed 's/^ */              /'; then
            clean=1; break
        fi
        warn "cut created alerts not in the full run (window ${pad}s); retrying wider"
    done
    [ "$clean" = 1 ] && ok "every alert in the cut is also in the full run" \
        || warn "could not get a clean cut; one alert may come from a cut edge"

    step "Preparing" "3/5 save what the demo capture should produce"
    rm -rf "$EXPECTED"; mkdir -p "$EXPECTED/alerts"
    local last; last="$(cat "$ROOT/work/runs/LATEST")"
    cp "$last"/*_raw.csv "$last"/fast.log "$last"/eve.json "$EXPECTED/alerts/"
    "$PY" scripts/evidence.py counts "$last" "$EXPECTED/alert_counts.json" >/dev/null
    "$PY" scripts/evidence.py provenance "$EXPECTED/PROVENANCE.md" "$DEMO_PCAP" "$pcap" "$CONFIG"
    ok "$(rel "$EXPECTED")/alert_counts.json: $(tr -d '\n "{}' < "$EXPECTED/alert_counts.json")"

    step "Preparing" "4/5 collect the original E1/E2 evidence"
    "$PY" scripts/evidence.py collect "$ROOT" > "$LOCAL/collect.log"
    grep '\[WARN\]' "$LOCAL/collect.log" | sed 's/^ *\[WARN\] *not found anywhere: /missing: /' | while read -r l; do warn "$l"; done
    ok "$(grep -c '\[ OK \]' "$LOCAL/collect.log") files copied; sources and SHA-256 in evidence/original_experiment/SOURCES.md"

    step "Preparing" "5/5 Decision Tree results"
    for f in train_decision_tree.py evaluate_decision_tree.py; do
        [ -f "ml_experiments/$f" ] || for src in original_code "$HOME/h-drive/Modbus-IDS/original_code"; do
            [ -f "$src/$f" ] && cp "$src/$f" ml_experiments/ && break
        done
    done
    if step_ml >/dev/null 2>&1 && [ -f "$LOCAL/ml_run/decision_tree_rules.txt" ]; then
        mkdir -p ml_experiments/results
        cp "$LOCAL/ml_run/decision_tree_rules.txt" ml_experiments/results/
        "$PY" scripts/evidence.py mlreport ml_experiments/results/DECISION_TREE_RESULTS.md \
            "$LOCAL/ml_run/train_output.txt" "$LOCAL/ml_run/ml_features.csv" \
            ml_experiments/test_run/modbus_records.csv "$LOCAL/ml_run/decision_tree_rules.txt" >/dev/null
        ok "ml_experiments/results/DECISION_TREE_RESULTS.md"
    else warn "Decision Tree could not run; see ./demo.sh ml"; fi
    python3 scripts/make_suricata_rules.py "$CONFIG" "$ROOT/suricata" >/dev/null && ok "suricata/modbus-ids.rules generated from the frozen calibration"
    step "Prepared" "next: ./demo.sh check, then ./demo.sh"
}

case "${1:-all}" in
    all)     step_check && step_tests && step_parse && step_detect && step_alerts && step_suricata && step_ml && step_results ;;
    check)   step_check ;;
    tests)   step_tests ;;
    parse)   step_parse ;;
    detect)  step_detect ;;
    alerts)  shift; step_alerts "$@" ;;
    watch)   [ -f "$ROOT/work/runs/LATEST" ] || { fail "no run yet: ./demo.sh detect first"; exit 1; }
             "$TOOL" watch latest --speed "${SPEED:-5}" ;;
    ml)      step_ml ;;
    suricata) step_suricata ;;
    results) step_results ;;
    saved)   step_saved ;;
    full)    step_full ;;
    prepare) step_prepare ;;
    -h|--help|help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//' ;;
    *) fail "unknown step '$1'"; sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
