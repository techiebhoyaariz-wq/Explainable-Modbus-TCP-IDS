"""Reproduce the original E1/E2/LEN experiment and verify it against the archived run.

Run from the project directory:
    ~/modbus-env/bin/python scripts/reproduce_and_verify.py

What it does (read-only on everything except its own output folders):
  1. Records the environment and re-runs the automated tests.
  2. Hashes the attack logs and checks them against the copies inside the UNB dataset.
  3. Checks each extracted capture against facts recorded by the archived run
     (benign13 request/write counts and duration; benign14-17 durations).
  4. Recalibrates on benign13 into reproduction/recalibrated_benign13.json
     (config/frozen_config.json is NOT modified) and compares every value.
  5. Runs the full experiment with the ORIGINAL frozen config -> results/
  6. Compares results/metrics.csv and the episode files with the archived run.
  7. L0 investigation: what makes up the benign13 L0 peak, and what L0/L1/L2 counted
     during every flooding episode.
  8. W1 investigation: which external brute-force episode W1 missed, and why.
  9. LEN: lists every malformed-message alert on the attack captures.

Everything is written to reproduction/REPORT.txt (plus CSV detail files).
"""
import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, os.getcwd())
from modbus_ids import rules  # noqa: E402
from modbus_ids import evaluate as ev  # noqa: E402

HOME = Path.home()
ap = argparse.ArgumentParser()
ap.add_argument("--spec", default="config/experiment.json")
ap.add_argument("--archive", default=str(HOME / "h-drive/Modbus-IDS-RESEARCH-ARCHIVE/results"))
ap.add_argument("--dataset", default=str(HOME / "modbus-data/Modbus Dataset"))
ap.add_argument("--out", default="reproduction")
ap.add_argument("--skip-tests", action="store_true")
args = ap.parse_args()

OUT = Path(args.out)
OUT.mkdir(exist_ok=True)
REPORT = OUT / "REPORT.txt"
_lines = []


def P(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    _lines.append(s)


def H(title):
    P("")
    P("=" * 78)
    P(title)
    P("=" * 78)


def save():
    REPORT.write_text("\n".join(_lines) + "\n")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def flag_names(v):
    v = int(v)
    names = [n for bit, n in [(0x02, "SYN"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK")]
             if v & bit]
    return "+".join(names) if names else f"0x{v:02x}"


def status(ok):
    return "PASS" if ok else "CHECK"


T_START = time.time()
spec = json.load(open(args.spec))
frozen = json.load(open(spec["frozen_config"]))
P(f"Reproduction and verification report - generated {time.strftime('%Y-%m-%d %H:%M:%S')}")
P(f"Project dir: {os.getcwd()}")

# --------------------------------------------------------------------------- 1. environment + tests
H("1. ENVIRONMENT AND AUTOMATED TESTS")
import scapy  # noqa: E402
P(f"Python {platform.python_version()} | pandas {pd.__version__} | numpy {np.__version__} | scapy {scapy.__version__}")
P(f"frozen config: {spec['frozen_config']} sha256 {sha256(spec['frozen_config'])}")
arch_meta_p = Path(args.archive) / "run_metadata.json"
if arch_meta_p.exists():
    am = json.load(open(arch_meta_p))
    P(f"archived run: config sha256 {am.get('config_sha256')} | Python {am.get('python')} | "
      f"pandas {am.get('pandas')} | scapy {am.get('scapy')}")
    P(f"  frozen config unchanged since archived run: {status(am.get('config_sha256') == sha256(spec['frozen_config']))}")
if not args.skip_tests:
    r = subprocess.run([sys.executable, "-m", "pytest", "-q"], capture_output=True, text=True)
    P("pytest: " + (r.stdout.strip().splitlines() or ["(no output)"])[-1])
save()

# --------------------------------------------------------------------------- 2. attack logs
H("2. ATTACK LOGS (project copy vs copy inside the UNB dataset)")
log_src = {
    "compromised-scada_03-15-2023-1.csv": "attack/compromised-scada/attack logs/03-15-2023/03-15-2023-1.csv",
    "compromised-scada_03-14-2023-2.csv": "attack/compromised-scada/attack logs/03-14-2023/03-14-2023-2.csv",
    "compromised-scada_03-14-2023-3.csv": "attack/compromised-scada/attack logs/03-14-2023/03-14-2023-3.csv",
    "external_02-01-2023-1.csv": "attack/external/external-attacker/attacker logs/02-01-2023/02-01-2023-1.csv",
}
for name, rel in log_src.items():
    mine = Path("data/logs") / name
    orig = Path(args.dataset) / rel
    h1 = sha256(mine) if mine.exists() else "MISSING"
    h2 = sha256(orig) if orig.exists() else "MISSING"
    P(f"{name:38s} project {h1[:16]}  dataset {h2[:16]}  {status(h1 == h2)}")
save()

# --------------------------------------------------------------------------- 3. capture identity
H("3. CAPTURE IDENTITY (extracted CSVs vs facts recorded by the archived run)")
arch_metrics = pd.read_csv(Path(args.archive) / "metrics.csv") if (Path(args.archive) / "metrics.csv").exists() else None
prefixes = {"benign13": spec["calibration"][0]}
prefixes.update({c["name"]: c["prefix"] for c in spec["captures"]})
cap_info = {}
for name, pre in prefixes.items():
    m = rules.load_messages(pre)
    p = rules.load_packets(pre)
    req = m[m["direction"] == "request"]
    wr = req[req["func_code"].isin(rules.WRITE_FCS)]
    hours_msgs = (m["ts"].max() - m["ts"].min()) / 3600
    cap_info[name] = dict(packets=len(p), requests=len(req), writes=len(wr), hours=hours_msgs,
                          start=rules._utc(p["ts"].min()), end=rules._utc(p["ts"].max()))
    P(f"{name:18s} packets {len(p):8d} requests {len(req):7d} writes {len(wr):5d} "
      f"duration {hours_msgs:6.2f} h  [{cap_info[name]['start']} -> {cap_info[name]['end']}]")
c13 = cap_info["benign13"]
P(f"benign13 requests {c13['requests']} (recorded {frozen['calibration_requests']}): "
  f"{status(c13['requests'] == frozen['calibration_requests'])}")
P(f"benign13 writes   {c13['writes']} (recorded {frozen['calibration_writes']}): "
  f"{status(c13['writes'] == frozen['calibration_writes'])}")
P(f"benign13 hours    {c13['hours']:.2f} (recorded {frozen['calibration_hours']}): "
  f"{status(abs(c13['hours'] - frozen['calibration_hours']) < 0.02)}")
if arch_metrics is not None:
    P("Archived evaluation hours per capture vs this extraction (evaluation hours exclude 60 s at each edge):")
    for name in prefixes:
        r = arch_metrics[(arch_metrics["capture"] == name)]
        if len(r) and "hours" in r.columns:
            P(f"  {name:18s} archived {float(r['hours'].iloc[0]):6.2f} h")
save()

# --------------------------------------------------------------------------- 4. recalibration
H("4. INDEPENDENT RECALIBRATION ON benign13 (frozen config is NOT modified)")
recal_path = OUT / "recalibrated_benign13.json"
recal = rules.calibrate(spec["calibration"], str(recal_path))
P(f"written: {recal_path}")
P(f"{'value':32s} {'frozen':>10s} {'recomputed':>12s}")
all_same = True
for kind in ("L0", "L1", "L2"):
    for w in ("0.1", "1.0"):
        a, b = frozen["rate"][kind][w], recal["rate"][kind][w]
        all_same &= a == b
        P(f"{kind + ' threshold @' + w + ' s':32s} {a:>10} {b:>12}  {status(a == b)}")
for k in ("calibration_requests", "calibration_writes", "calibration_hours"):
    a, b = frozen[k], recal[k]
    ok = (abs(a - b) < 0.02) if isinstance(a, float) else a == b
    all_same &= ok
    P(f"{k:32s} {a:>10} {b:>12}  {status(ok)}")
a, b = frozen["write_burst"]["threshold"], recal["write_burst"]["threshold"]
all_same &= a == b
P(f"{'W1 write-burst threshold':32s} {a:>10} {b:>12}  {status(a == b)}")
kf = {tuple(x) for x in frozen["known_writes"]}
kr = {tuple(x) for x in recal["known_writes"]}
all_same &= kf == kr
P(f"{'W1 known (dst, FC, address)':32s} {len(kf):>10} {len(kr):>12}  {status(kf == kr)}")
if kf != kr:
    P(f"  only in frozen: {sorted(kf - kr)}")
    P(f"  only in recomputed: {sorted(kr - kf)}")
P(f"OVERALL: frozen calibration independently reproduced: {status(all_same)}")
save()

# --------------------------------------------------------------------------- 5. run the experiment
H("5. FULL EXPERIMENT WITH THE ORIGINAL FROZEN CONFIG -> results/")
from modbus_ids.experiment import run  # noqa: E402
res, meta, cfg = run(args.spec, recalibrate=False)
P(f"runtime {meta['runtime_s']} s, peak memory {meta['peak_rss_mb']} MB")
cols = ["capture", "detector", "TP", "FP", "FN", "UNC", "precision", "recall", "f1",
        "episodes_observed", "episodes_detected", "raw_alerts", "incidents",
        "false_alarm_incidents", "false_alarms_per_hour"]
P(res[[c for c in cols if c in res.columns]].to_string(index=False))
save()

# --------------------------------------------------------------------------- 6. compare with archive
H("6. COMPARISON WITH THE ARCHIVED RUN")
if arch_metrics is None:
    P("archived metrics.csv not found - comparison skipped")
else:
    keys = ["capture", "detector"]
    num = [c for c in ["TP", "FP", "FN", "TN", "UNC", "episodes_observed", "episodes_detected",
                       "raw_alerts", "incidents", "false_alarm_incidents"]
           if c in res.columns and c in arch_metrics.columns]
    mg = arch_metrics[keys + num].merge(res[keys + num], on=keys, how="outer", suffixes=("_old", "_new"))
    diffs = []
    for _, r in mg.iterrows():
        for c in num:
            o, n = r[f"{c}_old"], r[f"{c}_new"]
            if not (pd.isna(o) and pd.isna(n)) and (pd.isna(o) or pd.isna(n) or float(o) != float(n)):
                diffs.append(dict(capture=r["capture"], detector=r["detector"], metric=c, archived=o, reproduced=n))
    d = pd.DataFrame(diffs)
    d.to_csv(OUT / "metric_differences.csv", index=False)
    P(f"rows compared: {len(mg)}; metric values compared: {len(mg) * len(num)}; differences: {len(d)}")
    P("IDENTICAL to the archived run" if d.empty else d.to_string(index=False))
    for cap in [c["name"] for c in spec["captures"] if c["kind"] == "attack"]:
        po, pn = Path(args.archive) / f"episodes_{cap}.csv", Path("results") / f"episodes_{cap}.csv"
        if po.exists() and pn.exists():
            eo, en = pd.read_csv(po), pd.read_csv(pn)
            P(f"episodes_{cap}: archived {len(eo)} rows ({int(eo['observed'].sum())} observed), "
              f"reproduced {len(en)} rows ({int(en['observed'].sum())} observed)")
            for df, lab in [(eo, "archived"), (en, "reproduced")]:
                P(f"  {lab:10s} by category/observed: "
                  + json.dumps({f"{k[0]}|{k[1]}": int(v) for k, v in df.groupby(['cat', 'observed']).size().items()}))
save()

# --------------------------------------------------------------------------- 7. L0 investigation
H("7. L0 INVESTIGATION (supervisor question: why did L0 miss every flood?)")
WIN = 0.1
T0 = frozen["rate"]["L0"]["0.1"]
p13 = rules.load_packets(spec["calibration"][0])
m13 = rules.load_messages(spec["calibration"][0])
s13 = rules.feature_series("L0", m13, p13)
P(f"(a) benign13: where does the L0 calibration maximum ({frozen['calibration_max']['L0']['0.1']} per 0.1 s) come from?")
peaks = []
for (s, d), ts in s13.items():
    c = rules.window_counts(ts, WIN)
    i = int(np.argmax(c))
    peaks.append((int(c[i]), s, d, float(ts[i])))
peaks.sort(reverse=True)
for n, s, d, t_end in peaks[:5]:
    P(f"  pair {s} -> {d}:502  peak {n} packets in window ending {rules._utc(t_end)}")
n, s, d, t_end = peaks[0]
w = p13[(p13["src"] == s) & (p13["dst"] == d) & (p13["dport"] == 502)
        & (p13["ts"] > t_end - WIN) & (p13["ts"] <= t_end)]
fc = w["tcp_flags"].map(flag_names).value_counts()
P(f"  composition of the peak window ({len(w)} packets): " + ", ".join(f"{k} {v}" for k, v in fc.items()))
P(f"  packets with payload: {int((w['payload_len'] > 0).sum())}; distinct source ports: {w['sport'].nunique()}")
w.to_csv(OUT / "benign13_L0_peak_window_packets.csv", index=False)
# how isolated is the peak? next-highest windows that do not overlap it
c_all = []
for (s2, d2), ts in s13.items():
    c = rules.window_counts(ts, WIN)
    far = np.abs(ts - t_end) > 5
    if far.any():
        c_all.append(int(c[far].max()))
second = max(c_all) if c_all else 0
P(f"  highest L0 count anywhere else in benign13 (>5 s away from that peak): {second} per 0.1 s")
pk_nr = p13[(p13["dport"] == 502) & ((p13["tcp_flags"].astype(int) & 0x04) == 0)]
mx_nr = max(int(rules.window_counts(np.sort(g["ts"].values), WIN).max())
            for _, g in pk_nr.groupby(["src", "dst"]))
P(f"  diagnostic only - L0 maximum if RST packets were excluded: {mx_nr} per 0.1 s "
  f"(NOT used by any detector)")

P("")
P("(b) compromised SCADA: L0 / L1 / L2 peak counts inside each observed flooding episode")
scada = next(c for c in spec["captures"] if c["name"] == "compromised_scada")
ms = rules.load_messages(scada["prefix"])
ps = rules.load_packets(scada["prefix"])
eps_s = pd.read_csv("results/episodes_compromised_scada.csv")
fl = eps_s[(eps_s["cat"] == "flooding") & eps_s["observed"]]
series = {k: rules.feature_series(k, ms, ps) for k in ("L0", "L1", "L2")}
rows = []
for _, e in fl.iterrows():
    row = dict(target=e["target"], start_utc=rules._utc(e["start"]), dur_s=round(e["end"] - e["start"], 3),
               log_rows=int(e["rows"]))
    for k in ("L0", "L1", "L2"):
        ts = series[k].get((scada["attacker"], e["target"]), np.array([]))
        if len(ts):
            c = rules.window_counts(ts, WIN)
            sel = (ts >= e["start"] - ev.PRE) & (ts <= e["end"] + 1.0)
            row[f"{k}_peak"] = int(c[sel].max()) if sel.any() else 0
        else:
            row[f"{k}_peak"] = 0
        row[f"{k}_thr"] = frozen["rate"][k]["0.1"]
    rows.append(row)
fd = pd.DataFrame(rows)
fd.to_csv(OUT / "flood_episode_peaks.csv", index=False)
P(fd.to_string(index=False) if len(fd) else "  (no observed flooding episodes)")

P("")
P("(c) where L0@0.1s alerted in the compromised SCADA capture (all its raw alerts)")
l0 = pd.read_csv("results/alerts/compromised_scada_L0_at_0.1s_raw.csv")
P(f"  raw alerts: {len(l0)}")
if len(l0):
    P("  by pair: " + json.dumps({f"{a}->{b}": int(v) for (a, b), v in l0.groupby(['src', 'dst']).size().items()}))
    P(f"  peak counts: min {l0['observed'].min()}, median {int(l0['observed'].median())}, max {l0['observed'].max()}")
    comp = []
    for _, a in l0.iterrows():
        ww = ps[(ps["src"] == a["src"]) & (ps["dst"] == a["dst"]) & (ps["dport"] == 502)
                & (ps["ts"] > a["trigger_start_ts"] - WIN) & (ps["ts"] <= a["trigger_end_ts"])]
        comp.append(ww["tcp_flags"].map(flag_names))
    allf = pd.concat(comp).value_counts() if comp else pd.Series(dtype=int)
    P("  TCP flags of packets inside L0 alert windows: " + ", ".join(f"{k} {v}" for k, v in allf.items()))
    near = []
    for _, a in l0.iterrows():
        dist = np.min(np.abs(fl["start"].values - a["trigger_start_ts"])) if len(fl) else np.nan
        near.append(dist)
    l0 = l0.assign(seconds_to_nearest_flood=near)
    P(f"  seconds from each L0 alert to the nearest flood episode start: min {np.nanmin(near):.1f}, "
      f"median {np.nanmedian(near):.1f}")
    l0.to_csv(OUT / "scada_L0_alerts_vs_floods.csv", index=False)
save()

# --------------------------------------------------------------------------- 8. W1 external miss
H("8. W1 ON EXTERNAL BRUTE-FORCE EPISODES (which one is missed, and why)")
ext = next(c for c in spec["captures"] if c["name"] == "external")
me = rules.load_messages(ext["prefix"])
ee = pd.read_csv("results/episodes_external.csv")
bf = ee[(ee["cat"] == "bruteforce") & ee["observed"]]
w1 = pd.read_csv("results/alerts/external_W1_raw.csv")
w0 = pd.read_csv("results/alerts/external_W0_raw.csv")
known = {tuple(k) for k in frozen["known_writes"]}
Tb = frozen["write_burst"]["threshold"]


def hits(al, e):
    if not len(al):
        return False
    a = al[(al["src"] == ext["attacker"]) & (al["dst"] == e["target"])]
    return bool(((a["trigger_start_ts"] <= e["end"] + ev.POST) & (a["trigger_end_ts"] >= e["start"] - ev.PRE)).any())


P(f"observed brute-force episodes: {len(bf)}; W0 detected {sum(hits(w0, e) for _, e in bf.iterrows())}; "
  f"W1 detected {sum(hits(w1, e) for _, e in bf.iterrows())}")
for _, e in bf.iterrows():
    if hits(w1, e):
        continue
    P(f"MISSED by W1: target {e['target']} {rules._utc(e['start'])} -> {rules._utc(e['end'])} "
      f"({int(e['rows'])} log rows; W0 {'detected' if hits(w0, e) else 'missed'})")
    wr = me[(me["src"] == ext["attacker"]) & (me["dst"] == e["target"]) & (me["direction"] == "request")
            & me["func_code"].isin(rules.WRITE_FCS) & (me["ts"] >= e["start"] - ev.PRE) & (me["ts"] <= e["end"] + ev.POST)]
    P(f"  attacker write requests in the episode: {len(wr)}")
    for _, r in wr.head(20).iterrows():
        a_ = -1 if pd.isna(r["address"]) else int(r["address"])
        k = (r["dst"], int(r["func_code"]), a_)
        P(f"   frame {int(r['frame'])} {rules._utc(r['ts'])} FC{int(r['func_code'])} address {a_} value {r['value']} "
          f"| in calibration context: {k in known}")
    if len(wr):
        c = rules.window_counts(np.sort(wr["ts"].values), 0.1)
        P(f"  max writes per 0.1 s in this episode: {int(c.max())} (W1 burst threshold {Tb})")
    lg = ev.load_logs(ext["logs"], e["start"] - 1, e["end"] + 1)
    lg = lg[(lg["e"] >= e["start"]) & (lg["e"] <= e["end"])]
    P("  attack-log rows: " + "; ".join(lg["Attack"].head(5).tolist()))
save()

# --------------------------------------------------------------------------- 9. LEN alerts
H("9. LEN ALERTS ON ATTACK CAPTURES")
for cap in [c for c in spec["captures"] if c["kind"] == "attack"]:
    pth = Path("results/alerts") / f"{cap['name']}_LEN_raw.csv"
    a = pd.read_csv(pth) if pth.exists() else pd.DataFrame()
    P(f"{cap['name']}: {len(a)} LEN raw alerts")
    if len(a):
        P(a[["src", "dst", "start_utc", "events", "explanation"]].to_string(index=False, max_colwidth=110))

H("DONE")
P(f"total runtime {time.time() - T_START:.0f} s. Report: {REPORT}. New results: results/ (archive untouched).")
save()
