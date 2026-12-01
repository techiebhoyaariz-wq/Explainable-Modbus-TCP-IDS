# checks on the scoring: direction of alerts, labels, and detectors with no alerts

import pandas as pd
import numpy as np

from modbus_ids import rules
from modbus_ids.evaluate import evaluate, mark_observed

T = 1_700_000_000.0
ATTACKER = "10.1.1.3"
TARGET = "10.1.1.4"


def packet_rows():
    # 10 minute capture, so there's something left after the 60 s edges are cut off
    return pd.DataFrame(dict(
        ts=T + np.arange(0, 601, 1.0),
        src=ATTACKER, dst=TARGET, dport=502, payload_len=12,
    ))


def test_reverse_direction_alert_does_not_count_as_attack_detection():
    packets = packet_rows()
    eps = pd.DataFrame([dict(target=TARGET, cat="flooding",
                             start=T + 300, end=T + 300.01, observed=True)])
    reverse = pd.DataFrame([dict(src=TARGET, dst=ATTACKER,
                                 trigger_start_ts=T + 300,
                                 trigger_end_ts=T + 300.01)])
    cap = dict(name="example", kind="attack", attacker=ATTACKER, logged_targets=[TARGET])
    result = evaluate("L0@0.1s", reverse, reverse, packets, cap, eps)
    assert result["episodes_observed"] == 1
    assert result["episodes_detected"] == 0


def test_off_port_packets_cannot_make_modbus_episode_observed():
    pkts = pd.DataFrame([dict(ts=T+300, src=ATTACKER, dst=TARGET, dport=8080, payload_len=100),
                         dict(ts=T+300.001, src=ATTACKER, dst=TARGET, dport=8080, payload_len=100)])
    eps = pd.DataFrame([dict(target=TARGET, cat="flooding", start=T+300, end=T+300.01)])
    result = mark_observed(eps, pkts, ATTACKER)
    assert not bool(result.iloc[0]["observed"])


def test_zero_alert_outputs_remain_readable_csvs(tmp_path):
    prefix = str(tmp_path / "empty")
    pd.DataFrame([dict(frame=1, ts=T, src=ATTACKER, dst=TARGET, dport=502,
                       sport=40000, tcp_flags=16, payload_len=0)]).to_csv(prefix+"_packets.csv", index=False)
    pd.DataFrame(columns=["frame", "ts", "src", "dst", "direction", "flags", "func_code",
                          "address", "value", "msg_in_segment"]).to_csv(prefix+"_messages.csv", index=False)
    cfg = {"rate": {k:{"0.1":10,"1.0":10} for k in ("L0","L1","L2")},
           "known_writes":[], "write_burst":{"threshold":2}}
    outputs = rules.run_all(prefix, cfg)
    for name, alerts in outputs.items():
        path = tmp_path / (name.replace("@", "_at_")+".csv")
        alerts.to_csv(path, index=False)
        loaded = pd.read_csv(path)
        assert len(loaded) == 0
        assert set(rules.ALERT_COLUMNS).issubset(set(loaded.columns))
