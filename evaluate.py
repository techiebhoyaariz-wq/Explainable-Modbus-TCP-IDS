import numpy as np
import pandas as pd

CATEGORY = {"L0": "flooding", "L1": "flooding", "L2": "flooding",
            "W0": "bruteforce", "W1": "bruteforce", "LEN": "length"}
EDGE_S, BIN_S, PRE, POST, MARGIN = 60.0, 1.0, 0.002, 0.020, 1.0


def _cat(text):
    s = text.lower()
    for k, c in [("flood", "flooding"), ("brute", "bruteforce"), ("stack", "stacking"),
                 ("length", "length"), ("recon", "recon"), ("replay", "replay"),
                 ("payload", "payload"), ("delay", "delay"), ("false data", "fdi")]:
        if k in s:
            return c
    return "other"


def load_logs(specs, lo, hi):
    """specs: list of 'path' or 'path::TARGET_IP' (for logs without a TargetIP column)."""
    rows = []
    for spec in specs:
        path, _, default_target = spec.partition("::")
        d = pd.read_csv(path, dtype=str, keep_default_na=False)
        d.columns = [c.strip() for c in d.columns]
        for c in d.columns:
            d[c] = d[c].str.strip()
        if "TargetIP" not in d.columns:
            d["TargetIP"] = default_target
        d["e"] = (pd.to_datetime(d["Timestamp"], format="%Y-%m-%d %H:%M:%S.%f")
                  - pd.Timestamp("1970-01-01")).dt.total_seconds()
        d = d[(d["e"] >= lo - 5) & (d["e"] <= hi + 5)]
        d["cat"] = d["Attack"].map(_cat)
        rows.append(d[["e", "TargetIP", "cat", "Attack"]])
    return pd.concat(rows, ignore_index=True).sort_values("e") if rows else \
        pd.DataFrame(columns=["e", "TargetIP", "cat", "Attack"])


def episodes(logrows, gap=1.0):
    out = []
    for (tgt, cat), g in logrows.groupby(["TargetIP", "cat"]):
        e = g["e"].sort_values().values
        s = p = e[0]; n = 1
        for x in e[1:]:
            if x - p > gap:
                out.append((tgt, cat, s, p, n)); s = x; n = 0
            p = x; n += 1
        out.append((tgt, cat, s, p, n))
    return pd.DataFrame(out, columns=["target", "cat", "start", "end", "rows"])


# minimum attacker data packets for an episode to count as "observed on the wire":
# a flood needs more than one request; every other attack can be a single message.
MIN_PACKETS = {"flooding": 2}


def mark_observed(eps, pkts, attacker):
    data = pkts[(pkts["src"] == attacker) & (pkts["dport"] == 502)
                & (pkts["payload_len"] > 0)]
    obs, npk = [], []
    for _, e in eps.iterrows():
        t = data.loc[data["dst"] == e["target"], "ts"].values
        n = int(((t >= e["start"] - PRE) & (t <= e["end"] + MARGIN)).sum())
        npk.append(n)
        obs.append(n >= MIN_PACKETS.get(e["cat"], 1))
    return eps.assign(observed=obs, attacker_data_packets=npk)


def _bins_for(intervals, t0, nb):
    """boolean array of bins overlapped by any [a, b] interval"""
    m = np.zeros(nb, bool)
    for a, b in intervals:
        i0, i1 = int(np.floor((a - t0) / BIN_S)), int(np.floor((b - t0) / BIN_S))
        i0, i1 = max(i0, 0), min(i1, nb - 1)
        if i1 >= i0:
            m[i0:i1 + 1] = True
    return m


def evaluate(detector, alerts, incidents, pkts, capture, eps=None):
    """capture: dict(name, kind 'benign'|'attack', attacker, logged_targets)"""
    cat = CATEGORY[detector.split("@")[0]]
    lo, hi = pkts["ts"].min() + EDGE_S, pkts["ts"].max() - EDGE_S
    nb = int(np.floor((hi - lo) / BIN_S))
    hours = nb * BIN_S / 3600
    if detector.startswith("LEN"):
        pairs = sorted(set(zip(pkts["src"], pkts["dst"])))
    else:
        cs = pkts[pkts["dport"] == 502]
        pairs = sorted(set(zip(cs["src"], cs["dst"])))
    att = capture.get("attacker")
    logged = set(capture.get("logged_targets", []))
    ad = pkts[(pkts["src"] == att) & (pkts["dport"] == 502)
              & (pkts["payload_len"] > 0)] if att else pkts.iloc[:0]
    att_data = {k: np.sort(g["ts"].values) for k, g in ad.groupby("dst")}
    tot = dict(TP=0, FP=0, FN=0, TN=0, UNC=0, FLAGGED_UNC=0) 
    for pair in pairs:
        s, d = pair
        pos_iv, unc_iv = [], []
        if capture["kind"] == "attack":
            if s not in logged and d not in logged:        # no complete log for this device
                unc_iv.append((lo - 1, hi + 1))
            if eps is not None and len(eps):
                for _, e in eps.iterrows():
                    # request-side attacks: the attacker is the SOURCE of the attack traffic
                    on_attack_pair = (s == att and d == e["target"])
                    same_target = e["target"] in pair
                    if e["cat"] == cat and e["observed"] and on_attack_pair:
                        # positive bins = bins that actually contain attacker data packets to the
                        # target inside the episode window (avoids empty "positive" bins created
                        # when the 2 ms margin crosses a bin boundary)
                        tt = att_data.get(e["target"], np.array([]))
                        tt = tt[(tt >= e["start"] - PRE) & (tt <= e["end"] + POST)]
                        pos_iv.extend((t, t) for t in tt)
                        unc_iv.append((e["start"] - MARGIN, e["end"] + MARGIN))
                    elif same_target:
                        unc_iv.append((e["start"] - MARGIN, e["end"] + MARGIN))
        pos = _bins_for(pos_iv, lo, nb)
        unc = _bins_for(unc_iv, lo, nb) & ~pos
        flag_iv = []
        if alerts is not None and len(alerts):
            a = alerts[(alerts["src"] == s) & (alerts["dst"] == d)]
            flag_iv = list(zip(a["trigger_start_ts"], a["trigger_end_ts"]))
        flg = _bins_for(flag_iv, lo, nb)
        neg = ~pos & ~unc
        tot["TP"] += int((flg & pos).sum()); tot["FN"] += int((~flg & pos).sum())
        tot["FP"] += int((flg & neg).sum()); tot["TN"] += int((~flg & neg).sum())
        tot["UNC"] += int(unc.sum())
        tot["FLAGGED_UNC"] += int((flg & unc).sum())   
    TP, FP, FN, TN = tot["TP"], tot["FP"], tot["FN"], tot["TN"]
    res = dict(capture=capture["name"], detector=detector, category=cat, hours=round(hours, 2), **tot,
               precision=TP / (TP + FP) if TP + FP else np.nan,
               recall=TP / (TP + FN) if TP + FN else np.nan,
               fpr=FP / (FP + TN) if FP + TN else np.nan)
    res["f1"] = (2 * res["precision"] * res["recall"] / (res["precision"] + res["recall"])
                 if TP and res["precision"] + res["recall"] else (0.0 if TP + FN else np.nan))
    # episode-level
    if eps is not None and len(eps) and capture["kind"] == "attack":
        mine = eps[eps["cat"] == cat]
        def hit(e):
            if alerts is None or not len(alerts):
                return False
            # Count only alerts on the attacker -> target request path.
            # Reverse-direction response alerts must not satisfy a request-attack episode.
            a = alerts[alerts["src"].eq(att) & alerts["dst"].eq(e["target"])]
            return bool(((a["trigger_start_ts"] <= e["end"] + POST) & (a["trigger_end_ts"] >= e["start"] - PRE)).any())
        det = mine.apply(hit, axis=1) if len(mine) else pd.Series(dtype=bool)
        obs = mine["observed"] if len(mine) else pd.Series(dtype=bool)
        res["episodes_observed"] = int(obs.sum())
        res["episodes_detected"] = int((det & obs).sum()) if len(mine) else 0
        res["episodes_logged_not_observed"] = int((~obs).sum()) if len(mine) else 0
    # alert volume and false alarms (incidents that touch only negative bins)
    res["raw_alerts"] = 0 if alerts is None else len(alerts)
    res["incidents"] = 0 if incidents is None else len(incidents)
    fa = 0
    if incidents is not None and len(incidents):
        for _, r in incidents.iterrows():
            if capture["kind"] == "benign":
                fa += 1; continue
            touched = False
            for _, e in (eps if eps is not None else pd.DataFrame()).iterrows():
                if e["target"] in (r["src"], r["dst"]) and r["trigger_start_ts"] <= e["end"] + MARGIN \
                        and r["trigger_end_ts"] >= e["start"] - MARGIN:
                    touched = True; break
            other = r["dst"] if r["src"] == att else r["src"]
            if not touched and (other in logged):
                fa += 1
    res["false_alarm_incidents"] = fa
    res["false_alarms_per_hour"] = round(fa / hours, 3) if hours else np.nan
    return res
