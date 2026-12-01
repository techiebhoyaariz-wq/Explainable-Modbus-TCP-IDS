#!/usr/bin/env bash
# re-runs my whole experiment from the dataset and checks the numbers match my saved results
#
#   ./reproduce.sh "/path/to/Modbus Dataset"
#
# 1. checks the 7 captures and 4 attack logs are the same files I used (SHA-256)
# 2. decodes the captures (slow part, 2-3 min each)
# 3. runs the experiment with the frozen thresholds
# 4. compares every value with evidence/original_experiment/metrics.csv
#
# the decoded captures are about 600 MB so they go in ~/.cache/modbus-ids/reproduce, not
# the H-drive. Running it again reuses them.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT" || exit 1
source scripts/env.sh

DATASET="$1"
if [ -z "$DATASET" ] && [ -d "$HOME/h-drive/Modbus Dataset" ]; then
    DATASET="$HOME/h-drive/Modbus Dataset"      # where it is on my VDI
fi
RUN="$LOCAL/reproduce"

# name in config/experiment.json | where it is in the dataset | SHA-256 of the file I used
PCAPS=(
 "benign13|benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap|64d569e47bd9a4e0d03d34a426b57b2e3d07698daf7594f6499fafb0bcc22c18"
 "benign14|benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap|0792a25357f036e2d5349e0ff69b1b722cb8e99b2678bb0c7709aef586f9b161"
 "benign15|benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap|5968d38c5cc52c7e469d94abae41a542ed6f19065c5b845e2b4cc4e80f4d0333"
 "benign16|benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap|eb72855d4244ae04604cff1acc6165091d5196b458d3f7f74331631810a538b0"
 "benign17|benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-17.pcap|4dcb9e8dcad706afe6a00f9523a311c96a2f5c94d1e880cfc55d9f2dace9db69"
 "scada0|attack/compromised-scada/scada-hmi/scada-hmi-network-capture/veth291ab9a-0.pcap|a17daaa93177e0287282dcf5898a2ba2352b381608136d0ff61a32087c260ce3"
 "ext0|attack/external/ied1a/ied1a-network-capture/veth4edc015-0.pcap|919e99ca82b07a19f5c6ff4339a99aedf6fc04cebe98bdb9b11388651b0b27b5"
)
LOGS=(
 "compromised-scada_03-15-2023-1.csv|attack/compromised-scada/attack logs/03-15-2023/03-15-2023-1.csv|0703d796f3e9623d1368cef9b60b23b28f700f6b7517389c52b131292e22fc9c"
 "compromised-scada_03-14-2023-2.csv|attack/compromised-scada/attack logs/03-14-2023/03-14-2023-2.csv|a2051f588d19a0a6c8513f671cfd9c4d0c239e21acd73c3d660d8c8710f1af66"
 "compromised-scada_03-14-2023-3.csv|attack/compromised-scada/attack logs/03-14-2023/03-14-2023-3.csv|2f77392786da164629e3051bd65fceb1557aa4cfe44571298360fa6ce5a67060"
 "external_02-01-2023-1.csv|attack/external/external-attacker/attacker logs/02-01-2023/02-01-2023-1.csv|75069d3594cb8d8b96e8c901b4f849470bff47b110382bb2b2c235f504226786"
)


step "1. Checking the input files"
if [ ! -d "$DATASET" ]; then
    fail "can't find the dataset, give the folder called 'Modbus Dataset':  ./reproduce.sh \"/path/to/Modbus Dataset\""
    say "download: https://www.unb.ca/cic/datasets/modbus-2023.html"
    exit 1
fi
ensure_deps || exit 1

if [ "$(sha config/frozen_config.json)" != "$EXPECTED_CONFIG_SHA" ]; then
    fail "config/frozen_config.json has been changed, so the results can't match"
    exit 1
fi
ok "frozen_config.json is unchanged"

mkdir -p "$RUN/work" "$RUN/data/logs" "$RUN/config"
cp config/frozen_config.json config/experiment.json "$RUN/config/"

bad=0
for entry in "${PCAPS[@]}" "${LOGS[@]}"; do
    IFS='|' read -r name path want <<< "$entry"
    f="$DATASET/$path"

    if [ ! -f "$f" ]; then
        fail "missing: $path"
        bad=1
        continue
    fi

    # hashing the big PCAPs takes a while, so remember the answer for next time
    stamp="$RUN/.sha_$name"
    if [ -f "$stamp" ] && [ "$(cut -d' ' -f1 "$stamp")" = "$(stat -c %s.%Y "$f")" ]; then
        got=$(cut -d' ' -f2 "$stamp")
    else
        got=$(sha "$f")
        echo "$(stat -c %s.%Y "$f") $got" > "$stamp"
    fi

    if [ "$got" = "$want" ]; then
        ok "$path"
    elif [ -n "$ALLOW_DIFFERENT_INPUTS" ]; then
        warn "different file: $path (testing only, the results won't match)"
    else
        fail "different file: $path"
        bad=1
    fi

    case "$name" in *.csv) cp "$f" "$RUN/data/logs/$name" ;; esac
done
[ "$bad" = 0 ] || { fail "the results can only match if the input files are the same"; exit 1; }


step "2. Decoding the captures"
for entry in "${PCAPS[@]}"; do
    IFS='|' read -r name path want <<< "$entry"
    out="$RUN/work/$name"

    if [ -f "${out}_messages.csv" ] && [ "$(cat "$out.source" 2>/dev/null)" = "$want" ]; then
        ok "$name (already done)"
        continue
    fi

    start=$(date +%s)
    "$PY" -m modbus_ids extract "$DATASET/$path" "$out" > "$out.log" 2>&1 || { fail "decoding $name failed, see $out.log"; exit 1; }
    echo "$want" > "$out.source"
    ok "$name ($(( $(date +%s) - start )) s)"
done


step "3. Running the experiment"
rm -rf "$RUN/results"
( cd "$RUN" && "$PY" -m modbus_ids experiment config/experiment.json ) > "$RUN/experiment.log" 2>&1 \
    || { fail "experiment failed, see $RUN/experiment.log"; exit 1; }
mkdir -p work/reproduce
cp "$RUN/results/metrics.csv" "$RUN/results/run_metadata.json" "$RUN/experiment.log" work/reproduce/
ok "results in work/reproduce/metrics.csv"


step "4. Comparing with my saved results"
"$PY" scripts/compare_metrics.py work/reproduce/metrics.csv evidence/original_experiment/metrics.csv | tee work/reproduce/COMPARISON.txt
match=${PIPESTATUS[0]}

for cap in compromised_scada external; do
    "$PY" modbus_ids/show_results.py --metrics work/reproduce/metrics.csv --capture "$cap"
done

echo
if [ "$match" = 0 ]; then
    ok "reproduced, the numbers are the same as my original run"
else
    warn "some values are different, they're listed above and in work/reproduce/COMPARISON.txt"
fi
exit "$match"
