import json

import numpy as np
import pandas as pd

from modbus_ids import rules
from modbus_ids.evaluate import evaluate, episodes, mark_observed

T0 = 1_700_000_000.0
SC, IED = "10.0.0.3", "10.0.0.4"
MSG_COLS = ["frame", "ts", "ts_utc", "src", "dst", "sport", "dport", "stream", "direction", "tcp_seq",
            "tcp_payload_len", "msg_in_segment", "trans_id", "proto_id", "mbap_len", "unit_id",
            "func_code", "is_exception", "exception_code", "address", "quantity", "value", "byte_count", "flags"]


def write_capture(prefix, burst=False, attack_writes=False, bad_len=False, hours=1.0):
    msgs, pkts = [], []
    f = 0

    def req(t, fc=3, addr=8, val=None, stacked=0, flags="", plen=12, mlen=6):
        nonlocal f
        f += 1
        msgs.append(dict(zip(MSG_COLS, [f, t, "", SC, IED, 40000, 502, 0, "request", 0, plen, stacked, f % 65536,
                                        0, mlen, 1, fc, 0, None, addr, None if fc in (5, 6) else 1, val, None, flags])))
        if stacked == 0:   # stacked messages share the packet of the first message
            pkts.append(dict(frame=f, ts=t, src=SC, dst=IED, sport=40000, dport=502, tcp_flags=24, payload_len=plen))
            pkts.append(dict(frame=f, ts=t + 0.0001, src=SC, dst=IED, sport=40000, dport=502, tcp_flags=2, payload_len=0))

    n = int(hours * 3600 / 5)
    for k in range(n):                                    # polling: 4 reads every 5 s
        for j in range(4):
            req(T0 + k * 5 + j * 0.02, fc=1 + j)
        if k % 100 == 0:                                  # a legitimate write every ~8 min
            req(T0 + k * 5 + 1.0, fc=6, addr=8, val=3)
    if burst:                                             # 100 stacked requests in ~5 ms at t=1000 s
        for j in range(100):
            req(T0 + 1000.3 + (j // 10) * 0.0005, fc=4, stacked=j % 10)
    if attack_writes:                                     # brute force: 50 FC5 writes, illegal value
        for j in range(50):
            req(T0 + 2000.2 + j * 0.0004, fc=5, addr=1, val=65535)
    if bad_len:
        req(T0 + 2500.5, fc=2, flags="mbap_len_exceeds_data;incomplete_at_connection_close", mlen=12)
    pd.DataFrame(msgs).sort_values("ts").to_csv(prefix + "_messages.csv", index=False)
    pd.DataFrame(pkts).sort_values("ts").to_csv(prefix + "_packets.csv", index=False)


def test_calibration_thresholds(tmp_path):
    p = str(tmp_path / "cal"); write_capture(p)
    cfg = rules.calibrate([p], str(tmp_path / "cfg.json"))
    # 4 polling requests fall within 0.06 s, so the 0.1 s and 1 s maxima are 4 -> threshold 5
    assert cfg["rate"]["L2"]["0.1"] == 5 and cfg["rate"]["L2"]["1.0"] == 5
    assert cfg["rate"]["L1"]["0.1"] == 5
    assert ["10.0.0.4", 6, 8] in cfg["known_writes"]


def test_flood_parsing_vs_generic(tmp_path):
    cal = str(tmp_path / "cal"); write_capture(cal)
    cfg = rules.calibrate([cal], str(tmp_path / "cfg.json"))
    att = str(tmp_path / "att"); write_capture(att, burst=True)
    m, p = rules.load_messages(att), rules.load_packets(att)
    l2 = rules.detect_rate("L2", m, p, cfg, 0.1)
    assert len(l2) == 1 and l2.iloc[0]["observed"] >= 100
    assert "stacked" in l2.iloc[0]["explanation"]
    # stacking hides 90 of the 100 requests from packet counters: 10 data packets only
    l1 = rules.detect_rate("L1", m, p, cfg, 0.1)
    assert len(l1) == 1 and l1.iloc[0]["observed"] < 20


def test_write_rules(tmp_path):
    cal = str(tmp_path / "cal"); write_capture(cal)
    cfg = rules.calibrate([cal], str(tmp_path / "cfg.json"))
    att = str(tmp_path / "att"); write_capture(att, attack_writes=True)
    m = rules.load_messages(att)
    w0, w1 = rules.detect_w0(m, cfg), rules.detect_w1(m, cfg)
    assert len(w0) > len(w1)                              # W0 also fires on every legitimate write
    assert len(w1) == 1 and w1.iloc[0]["events"] == 50    # only the brute-force burst
    assert "illegal value for FC5" in w1.iloc[0]["explanation"]
    assert "never seen" in w1.iloc[0]["explanation"]


def test_len_rule_and_incidents(tmp_path):
    cal = str(tmp_path / "cal"); write_capture(cal)
    cfg = rules.calibrate([cal], str(tmp_path / "cfg.json"))
    att = str(tmp_path / "att"); write_capture(att, bad_len=True)
    le = rules.detect_len(rules.load_messages(att), cfg)
    assert len(le) == 1 and "MBAP length 12" in le.iloc[0]["explanation"]
    raw = pd.DataFrame([dict(rule_id="X", detector="L2", src="a", dst="b", trigger_start_ts=t, trigger_end_ts=t + 0.5,
                             end_utc="", last_frame=1, observed=10, expected=5, events=10, explanation="e")
                        for t in (0, 2, 4, 20)])
    inc = rules.merge_incidents(raw)
    assert len(inc) == 2 and list(inc["raw_alerts"]) == [3, 1]


def test_evaluation_arithmetic(tmp_path):
    # capture of 600 s; one flood episode at t=300.0-300.01 on the attack pair; detector flags
    # bins 300 (TP) and 500 (FP). With 60 s edges dropped there are 479 bins.
    ts = T0 + np.arange(0, 600, 0.5)
    pkts = pd.DataFrame(dict(ts=ts, src=SC, dst=IED, dport=502, payload_len=12))
    eps = pd.DataFrame([dict(target=IED, cat="flooding", start=T0 + 300.0, end=T0 + 300.01, rows=2)])
    eps = mark_observed(eps, pkts, SC)
    assert eps["observed"].all()
    alerts = pd.DataFrame([dict(src=SC, dst=IED, trigger_start_ts=T0 + 300.005, trigger_end_ts=T0 + 300.005),
                           dict(src=SC, dst=IED, trigger_start_ts=T0 + 500.2, trigger_end_ts=T0 + 500.2)])
    cap = dict(name="t", kind="attack", attacker=SC, logged_targets=[IED])
    r = evaluate("L2@0.1s", alerts, alerts.assign(raw_alerts=1), pkts, cap, eps)
    assert (r["TP"], r["FP"], r["FN"]) == (1, 1, 0)
    assert r["UNC"] == 2                                  # the 1 s margin bins around the episode
    assert r["TP"] + r["FP"] + r["FN"] + r["TN"] + r["UNC"] == int(np.floor((600 - 0.5 - 120)))
    assert r["episodes_observed"] == 1 and r["episodes_detected"] == 1
    assert r["false_alarm_incidents"] == 1
