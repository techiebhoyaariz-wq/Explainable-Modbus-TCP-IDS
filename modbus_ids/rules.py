import json
from collections import Counter, defaultdict

import numpy as np
import pandas as pd


MODBUS_PORT = 502
WRITE_FCS = (5, 6, 15, 16)

LEGAL_VALUES = {5: {0x0000, 0xFF00}}    # FC5 write single coil can only be OFF (0x0000) or ON (0xFF00)

# parser flags that mean the message breaks the Modbus spec
LEN_FLAGS = ("mbap_len_exceeds_data", "mbap_len_invalid", "proto_id_nonzero",
             "pdu_len_mismatch", "pdu_len_unexpected")

INCIDENT_GAP = 5.0      # alerts closer than 5 s get merged into one incident
WINDOWS = (0.1, 1.0)    # 0.1 s is the main window, 1 s for comparison
MSG_GROUP_GAP = 1.0     # for W0, W1 and LEN: messages less than 1 s apart are one alert

ALERT_COLUMNS = ["rule_id", "detector", "window_s", "src", "dst",
                 "trigger_start_ts", "trigger_end_ts", "start_utc", "end_utc",
                 "observed", "expected", "unit", "events", "function_codes",
                 "first_frame", "last_frame", "explanation"]

DETECTORS = {
    "L0": ("GEN-TCP-RATE", "TCP packets"),
    "L1": ("GEN-DATA-RATE", "TCP data packets"),
    "L2": ("MB-FLOOD-001", "Modbus requests"),
    "W0": ("MB-WRITE-000", "write requests"),
    "W1": ("MB-WRITE-001", "suspicious write requests"),
    "LEN": ("MB-LEN-001", "malformed Modbus messages"),
}


def load_messages(prefix):
    m = pd.read_csv(prefix + "_messages.csv", low_memory=False)
    m["ts"] = m["ts"].astype(float)
    m["flags"] = m["flags"].fillna("")
    return m


def load_packets(prefix):
    p = pd.read_csv(prefix + "_packets.csv", low_memory=False)
    p["ts"] = p["ts"].astype(float)
    return p


def series_by_pair(df):
    # sorted timestamps for each (src, dst) pair
    return {k: np.sort(g["ts"].values) for k, g in df.groupby(["src", "dst"])}


def feature_series(kind, msgs, pkts):
    # what each flood detector counts, only traffic going to port 502
    if kind == "L0":
        return series_by_pair(pkts[pkts["dport"] == MODBUS_PORT])
    if kind == "L1":
        return series_by_pair(pkts[(pkts["dport"] == MODBUS_PORT) & (pkts["payload_len"] > 0)])
    if kind == "L2":
        return series_by_pair(msgs[msgs["direction"] == "request"])
    raise ValueError(kind)


def window_counts(ts, w):
    # for every event, how many events happened in the w seconds up to and including it
    return np.arange(1, len(ts) + 1) - np.searchsorted(ts, ts - w, side="right")


def calibrate(prefixes, out_path):
    # thresholds come from normal traffic only: highest value seen + 1
    cfg = {"threshold_rule": "highest value in benign calibration + 1",
           "calibration_inputs": list(prefixes), "windows": list(WINDOWS),
           "incident_gap_s": INCIDENT_GAP, "rate": {}, "calibration_max": {}}
    
    msgs = pd.concat([load_messages(p) for p in prefixes], ignore_index=True)

    pkts = pd.concat([load_packets(p) for p in prefixes], ignore_index=True)

    for kind in ("L0", "L1", "L2"):
        series = {}

        for p in prefixes:      # each file on its own so a window never goes across two files
            mm, pp = load_messages(p), load_packets(p)

            for k, v in feature_series(kind, mm, pp).items():
                series.setdefault(k, []).append(v)

        cfg["rate"][kind], cfg["calibration_max"][kind] = {}, {}
        for w in WINDOWS:
            mx = max(int(window_counts(a, w).max()) for arrs in series.values() for a in arrs if len(a))
            cfg["rate"][kind][str(w)] = mx + 1
            cfg["calibration_max"][kind][str(w)] = mx

    # for W1: every (destination, function code, address) that gets written in normal traffic
    wr = msgs[(msgs["direction"] == "request") & msgs["func_code"].isin(WRITE_FCS)]
    known = sorted({(d, int(f), int(a)) for d, f, a in zip(wr["dst"], wr["func_code"], wr["address"].fillna(-1))})

    cfg["known_writes"] = [list(k) for k in known]
    wmax = 0

    for p in prefixes:
        mm = load_messages(p)
        w_ = mm[(mm["direction"] == "request") & mm["func_code"].isin(WRITE_FCS)]
        for _, g in w_.groupby(["src", "dst"]):
            wmax = max(wmax, int(window_counts(np.sort(g["ts"].values), 0.1).max()))

    # highest number of writes in 0.1 s in normal traffic
    cfg["write_burst"] = {"window_s": 0.1, "threshold": wmax + 1, "calibration_max": wmax}
    cfg["calibration_writes"] = int(len(wr))
    cfg["calibration_requests"] = int((msgs["direction"] == "request").sum())

    cfg["calibration_hours"] = round(sum(
        (lambda m: (m["ts"].max() - m["ts"].min()) / 3600)(load_messages(p)) for p in prefixes), 3)

    with open(out_path, "w") as f:
        json.dump(cfg, f, indent=2)
    return cfg


def _group(times, gap):
    # splits sorted times into groups, a new group starts after a gap of `gap` seconds or more
    if not len(times):
        return []

    out, cur = [], [0]
    for i in range(1, len(times)):
        if times[i] - times[i - 1] < gap:
            cur.append(i)
        else:
            out.append(cur)
            cur = [i]
    out.append(cur)

    return out


def _utc(t):
    return pd.to_datetime(t, unit="s").strftime("%Y-%m-%d %H:%M:%S.%f")


def merge_incidents(alerts, gap=INCIDENT_GAP):
    # alerts from the same rule and same src/dst less than 5 s apart become one incident
    if alerts.empty:
        return alerts.assign(raw_alerts=[])

    rows = []
    for (rid, s, d), g in alerts.sort_values("trigger_start_ts").groupby(["rule_id", "src", "dst"]):
        cur = None
        for _, r in g.iterrows():
            if cur is not None and r["trigger_start_ts"] - cur["trigger_end_ts"] < gap:
                cur["trigger_end_ts"] = max(cur["trigger_end_ts"], r["trigger_end_ts"])
                cur["end_utc"] = r["end_utc"]
                cur["last_frame"] = r["last_frame"]
                cur["observed"] = max(cur["observed"], r["observed"])
                cur["events"] += r["events"]
                cur["raw_alerts"] += 1
            else:
                if cur is not None:
                    rows.append(cur)
                cur = dict(r)
                cur["raw_alerts"] = 1
        rows.append(cur)

    out = pd.DataFrame(rows)
    out["explanation"] = out.apply(lambda r: (
        f"Incident of {r['raw_alerts']} alert(s), {r['events']} {DETECTORS[r['detector']][1]}; "
        f"peak {r['observed']} vs threshold {r['expected']}. First alert: {r['explanation']}"), axis=1)
    return out


def detect_rate(kind, msgs, pkts, cfg, window):
    # flood detectors L0, L1, L2: alert when the count in the window reaches the threshold
    T = cfg["rate"][kind][str(window)]
    rule_id, unit = DETECTORS[kind]

    req = msgs[msgs["direction"] == "request"]
    alerts = []

    for (s, d), ts in feature_series(kind, msgs, pkts).items():

        c = window_counts(ts, window)
        hit = np.where(c >= T)[0]

        for grp in _group(ts[hit], window):
            idx = hit[grp]

            t0, t1 = ts[idx[0]], ts[idx[-1]]
            peak = int(c[idx].max())

            # the Modbus requests behind the alert, so the explanation can show them
            sup = req[(req["src"] == s) & (req["dst"] == d) & (req["ts"] > t0 - window) & (req["ts"] <= t1)]
            fcs = dict(Counter(sup["func_code"].astype(int))) if len(sup) else {}
            stacked = int((sup["msg_in_segment"] > 0).sum()) if len(sup) else 0

            if kind == "L2":
                why = (f"{peak} Modbus requests from {s} to {d} within {window:g} s "
                       f"(threshold {T} = benign maximum {T-1} + 1). Function codes {fcs}; "
                       f"{stacked} requests were stacked in shared TCP segments.")
            else:
                why = (f"{peak} {unit} from {s} to {d}:502 within {window:g} s "
                       f"(threshold {T} = benign maximum {T-1} + 1). "
                       f"This detector does not read Modbus content.")

            alerts.append(dict(
                rule_id=rule_id, detector=kind, window_s=window, src=s, dst=d,
                trigger_start_ts=t0, trigger_end_ts=t1, start_utc=_utc(t0 - window), end_utc=_utc(t1),
                observed=peak, expected=T, unit=unit, events=int(len(idx)),
                function_codes=json.dumps(fcs),
                first_frame=int(sup["frame"].iloc[0]) if len(sup) else -1,
                last_frame=int(sup["frame"].iloc[-1]) if len(sup) else -1,
                explanation=why))
    return pd.DataFrame(alerts)


def _message_alerts(trig, kind, cfg, reasons_col=None):
    # builds the alert rows and explanations for W0, W1 and LEN
    rule_id, unit = DETECTORS[kind]
    alerts = []

    for (s, d), g in trig.sort_values("ts").groupby(["src", "dst"]):
        ts = g["ts"].values

        for grp in _group(ts, MSG_GROUP_GAP):
            sub = g.iloc[grp]
            fcs = dict(Counter(sub["func_code"].astype(int)))
            addrs = dict(Counter(sub["address"].dropna().astype(int)).most_common(5))
            vals = dict(Counter(sub["value"].dropna().astype(int)).most_common(3)) if "value" in sub else {}

            if kind == "W0":
                why = (f"{len(sub)} write request(s) from {s} to {d} (function codes {fcs}, "
                       f"addresses {addrs}). Rule fires on every write; it uses no context.")
                expected = "no writes"
            elif kind == "W1":
                rs = Counter(r for x in sub["reasons"] for r in x.split(";") if r)
                why = (f"{len(sub)} suspicious write(s) from {s} to {d}: "
                       + ", ".join(f"{n} x {r}" for r, n in rs.items())
                       + f". Function codes {fcs}, addresses {addrs}, values {vals}.")
                expected = (f"writes only to (dst, function, address) seen in calibration; legal values; "
                            f"< {cfg['write_burst']['threshold']} writes per 0.1 s")
            else:  # LEN
                fl = Counter(f for x in sub["flags"] for f in x.split(";") if f in LEN_FLAGS)
                ex = sub.iloc[0]

                descriptions = {
                    "pdu_len_mismatch": "Modbus PDU structure does not match its expected length",
                    "mbap_len_exceeds_data": "Declared MBAP length exceeds available message data",
                    "mbap_len_invalid": "Invalid MBAP length"
                }

                problems = []
                for flag, count in fl.items():
                    meaning = descriptions.get(flag, flag)
                    problems.append(f"{count} x {meaning}")

                why = (
                    f"{len(sub)} malformed Modbus message(s) from {s} to {d}. "
                    f"Reason: {', '.join(problems)}. "
                    f"Example frame: {int(ex['frame'])}, MBAP length {int(ex['mbap_len'])}."
                )
                expected = "MBAP length == bytes present; protocol id 0; PDU size valid for the function code"

            alerts.append(dict(
                rule_id=rule_id, detector=kind, window_s=None, src=s, dst=d,
                trigger_start_ts=ts[grp[0]], trigger_end_ts=ts[grp[-1]],
                start_utc=_utc(ts[grp[0]]), end_utc=_utc(ts[grp[-1]]),
                observed=int(len(sub)), expected=expected, unit=unit, events=int(len(sub)),
                function_codes=json.dumps(fcs),
                first_frame=int(sub["frame"].iloc[0]), last_frame=int(sub["frame"].iloc[-1]),
                explanation=why))

    return pd.DataFrame(alerts)


def detect_w0(msgs, cfg):
    # baseline: every write request is an alert
    w = msgs[(msgs["direction"] == "request") & msgs["func_code"].isin(WRITE_FCS)]
    return _message_alerts(w, "W0", cfg)


def detect_w1(msgs, cfg):
    # only writes that look unusual compared to normal traffic
    w = msgs[(msgs["direction"] == "request") & msgs["func_code"].isin(WRITE_FCS)].copy()

    if w.empty:
        return pd.DataFrame()

    known = {tuple(k) for k in cfg["known_writes"]}
    T = cfg["write_burst"]["threshold"]
    reasons = defaultdict(list)

    # 1. a target that never gets written in normal traffic
    for i, d, f, a in zip(w.index, w["dst"], w["func_code"], w["address"].fillna(-1)):
        if (d, int(f), int(a)) not in known:
            reasons[i].append(f"write to (FC{int(f)}, address {int(a)}) never seen for {d} in calibration")

    # 2. a value the spec doesn't allow
    for i, f, v in zip(w.index, w["func_code"], w["value"]):
        if int(f) in LEGAL_VALUES and not pd.isna(v) and int(v) not in LEGAL_VALUES[int(f)]:
            reasons[i].append(f"illegal value for FC{int(f)}")

    # 3. too many writes too quickly
    for _, g in w.groupby(["src", "dst"]):
        g = g.sort_values("ts")
        c = window_counts(g["ts"].values, 0.1)
        for i in g.index[c >= T]:
            reasons[i].append(f"write burst >= {T} per 0.1 s")

    w["reasons"] = [";".join(reasons.get(i, [])) for i in w.index]
    trig = w[w["reasons"] != ""]

    return _message_alerts(trig, "W1", cfg) if len(trig) else pd.DataFrame()


def detect_len(msgs, cfg):
    # any message the parser flagged as breaking the spec
    bad = msgs[msgs["flags"].fillna("").apply(lambda x: any(f in x for f in LEN_FLAGS))]
    return _message_alerts(bad, "LEN", cfg) if len(bad) else pd.DataFrame()


def run_all(prefix, cfg):
    # runs every detector on one capture
    msgs, pkts = load_messages(prefix), load_packets(prefix)

    out = {}
    for kind in ("L0", "L1", "L2"):
        for w in WINDOWS:
            out[f"{kind}@{w:g}s"] = detect_rate(kind, msgs, pkts, cfg, w)
    out["W0"] = detect_w0(msgs, cfg)
    out["W1"] = detect_w1(msgs, cfg)
    out["LEN"] = detect_len(msgs, cfg)

    # a detector with no alerts still gets a CSV with the column names
    for name, alerts in out.items():
        if alerts.empty and len(alerts.columns) == 0:
            out[name] = pd.DataFrame(columns=ALERT_COLUMNS)
    return out
