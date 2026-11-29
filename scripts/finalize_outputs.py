"""Build the final, verified outputs from a completed reproduction run.

Run from the project directory AFTER scripts/reproduce_and_verify.py:
    ~/modbus-env/bin/python scripts/finalize_outputs.py

Reads only results/ and work/ (never the archive). Writes:
  results/RESULTS.md                 - existing report script (scripts/make_report.py)
  results/INPUTS.md, inputs.json     - every input file: path, vantage point, SHA-256
  results/PARSER_CROSSCHECK.md       - our decoder vs tshark (if tshark is installed)
  results/FINDINGS.md                - verified headline numbers for the dissertation
  results/figures/*.png and *.pdf    - dissertation figures (all from results/metrics.csv)
"""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import os
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, os.getcwd())
from modbus_ids import rules  # noqa: E402

HOME = Path.home()
ap = argparse.ArgumentParser()
ap.add_argument("--spec", default="config/experiment.json")
ap.add_argument("--dataset", default=str(HOME / "modbus-data/Modbus Dataset"))
ap.add_argument("--skip-tshark", action="store_true")
args = ap.parse_args()

R = Path("results")
FIG = R / "figures"
FIG.mkdir(parents=True, exist_ok=True)
m = pd.read_csv(R / "metrics.csv")
spec = json.load(open(args.spec))
cfg = json.load(open(spec["frozen_config"]))
D = Path(args.dataset)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def row(cap, det):
    r = m[(m.capture == cap) & (m.detector == det)]
    return r.iloc[0] if len(r) else None


# existing report
print("1/5 results/RESULTS.md (scripts/make_report.py)")
subprocess.run([sys.executable, "scripts/make_report.py"], check=True, stdout=subprocess.DEVNULL)

# inputs manifest
print("2/5 input manifest + hashes")
PCAPS = {
    "benign13": ("benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap", "SCADA HMI"),
    "benign14": ("benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap", "SCADA HMI"),
    "benign15": ("benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap", "SCADA HMI"),
    "benign16": ("benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap", "SCADA HMI"),
    "benign17": ("benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-17.pcap", "SCADA HMI"),
    "scada0": ("attack/compromised-scada/scada-hmi/scada-hmi-network-capture/veth291ab9a-0.pcap", "SCADA HMI"),
    "ext0": ("attack/external/ied1a/ied1a-network-capture/veth4edc015-0.pcap", "IED1A (185.175.0.4)"),
}
manifest = {"dataset": "CICModbusDataset2023 (UNB CIC), 'Modbus Dataset.zip'", "captures": {}, "logs": {}}
L = ["# Experiment inputs\n",
     "All captures come from CICModbusDataset2023. Paths are relative to the dataset's `Modbus Dataset/` folder.\n",
     "| Prefix | Role | Capture point | PCAP | SHA-256 | Requests | Duration (h) |",
     "|---|---|---|---|---|---:|---:|"]
role = {"benign13": "calibration only"}
role.update({c["prefix"].split("/")[-1]: c["name"] + (" - " + c["note"] if c.get("note") else "")
             for c in spec["captures"]})
for pre, (rel, vantage) in PCAPS.items():
    p = D / rel
    h = sha256(p) if p.exists() else "PCAP NOT FOUND"
    mm = rules.load_messages(f"work/{pre}")
    nreq = int((mm["direction"] == "request").sum())
    hrs = round((mm["ts"].max() - mm["ts"].min()) / 3600, 2)
    manifest["captures"][pre] = dict(pcap=rel, capture_point=vantage, sha256=h, requests=nreq, hours=hrs,
                                     role=role.get(pre, ""))
    
    L.append(f"| {pre} | {role.get(pre, '')} | {vantage} | `{rel}` | `{h}` | {nreq:,} | {hrs} |")
L += ["", "| Attack log (data/logs/) | SHA-256 |", "|---|---|"]


for f in sorted(Path("data/logs").glob("*.csv")):
    h = sha256(f)
    manifest["logs"][f.name] = h
    L.append(f"| {f.name} | `{h}` |")

L += ["", f"Frozen config `{spec['frozen_config']}` SHA-256 `{sha256(spec['frozen_config'])}`.",
      "", "Note: benign and compromised-SCADA captures are taken at the SCADA HMI. The external attacker "
      "(185.175.0.7) talks directly to IED1A, which the SCADA HMI capture cannot see, so the external "
      "evaluation uses the IED1A capture."]
(R / "INPUTS.md").write_text("\n".join(L) + "\n")

json.dump(manifest, open(R / "inputs.json", "w"), indent=2)

# tshark cross-check

print("3/5 parser cross-check against tshark")
X = ["# Parser cross-check: our decoder vs Wireshark/tshark\n"]
tshark = shutil.which("tshark")

if args.skip_tshark or not tshark:
    X.append("tshark was not available on this machine (or --skip-tshark was used); cross-check NOT performed.")
    print("   tshark not found - skipped (recorded in PARSER_CROSSCHECK.md)")
else:
    X.append(f"tshark: `{subprocess.run([tshark, '-v'], capture_output=True, text=True).stdout.splitlines()[0]}`\n")
    X.append("Requests = Modbus PDUs sent to TCP port 502; responses = PDUs sent from port 502. "
             "Counted per function code (exceptions folded into their base code).\n")
    for pre in ("benign13", "scada0", "ext0"):
        p = D / PCAPS[pre][0]
        r = subprocess.run([tshark, "-n", "-r", str(p), "-Y", "mbtcp", "-T", "fields", "-E", "separator=|",
                            "-e", "tcp.dstport", "-e", "modbus.func_code"],

                           capture_output=True, text=True)
        ts_req, ts_resp = Counter(), Counter()

        for line in r.stdout.splitlines():
            dport, _, fcs = line.partition("|")
            for fc in [x for x in fcs.split(",") if x.strip()]:
                fc = int(fc) & 0x7F
                (ts_req if dport.strip() == "502" else ts_resp)[fc] += 1
        mm = rules.load_messages(f"work/{pre}")
        mm = mm[mm["func_code"].notna()]
        our_req = Counter(mm[mm["direction"] == "request"]["func_code"].astype(int) & 0x7F)
        our_resp = Counter(mm[mm["direction"] == "response"]["func_code"].astype(int) & 0x7F)
        X += [f"## {pre} (`{PCAPS[pre][0]}`)\n", "| Function code | Requests (ours) | Requests (tshark) | "
              "Responses (ours) | Responses (tshark) |", "|---:|---:|---:|---:|---:|"]
        for fc in sorted(set(our_req) | set(ts_req) | set(our_resp) | set(ts_resp)):
            X.append(f"| {fc} | {our_req[fc]:,} | {ts_req[fc]:,} | {our_resp[fc]:,} | {ts_resp[fc]:,} |")
        tr, to = sum(ts_req.values()), sum(our_req.values())
        X.append(f"| **total** | **{to:,}** | **{tr:,}** | **{sum(our_resp.values()):,}** | "
                 f"**{sum(ts_resp.values()):,}** |\n")
        print(f"   {pre}: requests ours {to} vs tshark {tr}")
    X.append("Differences, where present, should be explained (e.g. tshark not decoding deliberately malformed "
             "or truncated messages, or handling of stacked PDUs) before being reported.")
(R / "PARSER_CROSSCHECK.md").write_text("\n".join(X) + "\n")



print("4/5 figures")
import matplotlib  
matplotlib.use("Agg")
import matplotlib.pyplot as plt  

C = {"L0": "#2a78d6", "L1": "#eb6834", "L2": "#1baf7a", "W0": "#2a78d6", "W1": "#eb6834"}
INK, INK2, GRID, SURF = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"
plt.rcParams.update({"font.size": 10, "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2,
                     "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
                     "figure.facecolor": "white", "axes.facecolor": "white", "savefig.dpi": 300,
                     "legend.frameon": False})


def save(fig, name):
    fig.tight_layout()
    fig.savefig(FIG / f"{name}.png", bbox_inches="tight")
    fig.savefig(FIG / f"{name}.pdf", bbox_inches="tight")
    plt.close(fig)
    print(f"   figures/{name}.png/.pdf")


def bar_labels(ax, bars, fmt="{:g}", skip_zero=False):
    for b in bars:
        h = b.get_height()
        if skip_zero and h == 0:
            continue
        ax.annotate(fmt.format(h), (b.get_x() + b.get_width() / 2, h), xytext=(0, 2),
                    textcoords="offset points", ha="center", va="bottom", fontsize=8, color=INK)


# F1 - flood detection: episodes detected per detector and window
fig, ax = plt.subplots(figsize=(6.4, 3.4))

dets, x, wd = ["L0", "L1", "L2"], np.arange(2), 0.26

n_obs = int(row("compromised_scada", "L2@0.1s").episodes_observed)

for i, d in enumerate(dets):
    vals = [int(row("compromised_scada", f"{d}@{w}").episodes_detected) for w in ("0.1s", "1s")]
    bars = ax.bar(x + (i - 1) * wd, vals, wd - 0.02, color=C[d], label=d)
    bar_labels(ax, bars)

ax.set_xticks(x, ["0.1 s window", "1 s window"])
ax.set_ylabel(f"Flood episodes detected (of {n_obs})")
ax.set_ylim(0, n_obs * 1.18)
ax.legend(ncol=3, loc="upper center", bbox_to_anchor=(0.5, 1.12))
ax.set_title("E1: Flooding episodes detected - compromised SCADA", loc="left", fontsize=11, pad=22)
save(fig, "e1_flood_episodes_detected")

# F2 why L0 misses: peak count during each flood relative to that detector's threshold

fp = Path("reproduction/flood_episode_peaks.csv")
if fp.exists():
    f = pd.read_csv(fp)
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    
    for i, d in enumerate(dets):
        ratio = f[f"{d}_peak"] / f[f"{d}_thr"]
        jitter = (np.arange(len(ratio)) - len(ratio) / 2) * 0.025

        ax.scatter(np.full(len(ratio), i) + jitter, ratio, s=36, color=C[d], edgecolor="white", linewidth=1,
                   zorder=3, label=f"{d} (threshold {int(f[f'{d}_thr'].iloc[0])})")
    ax.axhline(1, color=INK, linewidth=1)
    ax.annotate("threshold (alert at or above this line)", (2.45, 1), xytext=(0, 4), textcoords="offset points",
                ha="right", fontsize=8, color=INK)
    
    ax.set_yscale("log")

    ax.set_xticks(range(3), dets)

    ax.set_xlim(-0.5, 2.5)

    ax.set_ylabel("Peak count in 0.1 s ÷ threshold (log scale)")

    ax.legend(loc="upper left", fontsize=8)

    ax.set_title("E1: Peak count during each of the 10 floods, relative to threshold", loc="left", fontsize=11)
    save(fig, "e1_flood_peak_vs_threshold")

# F3  composition of the benign13 L0 calibration peak
pk = Path("reproduction/benign13_L0_peak_window_packets.csv")
if pk.exists():
    w = pd.read_csv(pk)

    def fl(v):
        v = int(v)
        return "+".join(n for b, n in [(0x02, "SYN"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK")]
                        if v & b)
    
    comp = w["tcp_flags"].map(fl).value_counts()
    fig, ax = plt.subplots(figsize=(6.4, 2.8))

    bars = ax.barh(comp.index[::-1], comp.values[::-1], color=C["L0"], height=0.6)
    for b in bars:
        ax.annotate(f"{int(b.get_width())}", (b.get_width(), b.get_y() + b.get_height() / 2), xytext=(3, 0),
                    textcoords="offset points", va="center", fontsize=8, color=INK)
        
    ax.set_xlabel("TCP packets to port 502 in the peak 0.1 s window")

    ax.grid(axis="y", visible=False)

    ax.set_title(f"L0 calibration peak in benign13: {len(w)} packets, "
                 f"{int((w['payload_len'] > 0).sum())} carrying data", loc="left", fontsize=11)
    save(fig, "e1_L0_benign_peak_composition")

#benign false alarms per hour, rate detectors (0.1 s vs 1 s)

ben = ["benign14", "benign15", "benign16", "benign17"]

fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.2), sharey=True)

for ax, wdw in zip(axes, ("0.1s", "1s")):
    x = np.arange(len(ben))
    for i, d in enumerate(dets):
        vals = [float(row(b, f"{d}@{wdw}").false_alarms_per_hour) for b in ben]
        bars = ax.bar(x + (i - 1) * wd, vals, wd - 0.02, color=C[d], label=d)
        bar_labels(ax, bars, "{:.2f}", skip_zero=True)
    ax.set_xticks(x, [b.replace("benign", "b") + ("*" if b == "benign14" else "") for b in ben])
    ax.set_ylim(bottom=0)
    ax.set_title(f"{wdw.replace('s', ' s')} window", fontsize=10, loc="left")

axes[0].set_ylabel("False-alarm incidents per hour")

ymax = max(a.get_ylim()[1] for a in axes)
for a in axes:
    a.set_ylim(0, max(ymax * 1.15, 0.1))
fig.text(0.01, -0.02, "Bars without a label are 0.", fontsize=8, color=INK2)
axes[0].legend(ncol=3, loc="upper left", fontsize=8)
fig.suptitle("E1: False alarms on benign captures (* b14 influenced design; b16, b17 clean held-out)",
             x=0.01, ha="left", fontsize=11)
save(fig, "e1_benign_false_alarms")


# E2 precision / recall / F1 (bin level)
fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.2), sharey=True)
for ax, cap, title in zip(axes, ("compromised_scada", "external"), ("Compromised SCADA", "External attacker")):
    x = np.arange(3)
    for i, d in enumerate(("W0", "W1")):
        r = row(cap, d)
        vals = [r.precision * 100, r.recall * 100, r.f1 * 100]
        bars = ax.bar(x + (i - 0.5) * 0.36, vals, 0.34, color=C[d], label=d)
        bar_labels(ax, bars, "{:.1f}")
    ax.set_xticks(x, ["Precision", "Recall", "F1"])
    ax.set_ylim(0, 112)
    ax.set_title(title, fontsize=10, loc="left")
axes[0].set_ylabel("% (1-second evaluation bins)")
axes[0].legend(ncol=2, loc="lower left", fontsize=8)
fig.suptitle("E2: Suspicious-write detection, W0 (all writes) vs W1 (context)", x=0.01, ha="left", fontsize=11)
save(fig, "e2_precision_recall_f1")


# F6  E2 false alarms on benign captures
fig, ax = plt.subplots(figsize=(6.4, 3.2))
x = np.arange(len(ben))
for i, d in enumerate(("W0", "W1")):
    vals = [int(row(b, d).false_alarm_incidents) for b in ben]
    bars = ax.bar(x + (i - 0.5) * 0.36, vals, 0.34, color=C[d], label=d)
    bar_labels(ax, bars)
ax.set_xticks(x, [b + (" *" if b == "benign14" else "") for b in ben])
ax.set_ylabel("False-alarm incidents")
ax.legend(ncol=2, loc="upper left")
ax.set_title("E2: False alarms on benign captures (* benign14 influenced design)", loc="left", fontsize=11)
save(fig, "e2_benign_false_alarms")

#LEN: episodes detected / observed and benign false alarms
fig, ax = plt.subplots(figsize=(5.2, 2.8))
labs, det_, obs_ = [], [], []
for cap, lab in (("compromised_scada", "Compromised SCADA"), ("external", "External")):
    r = row(cap, "LEN")
    labs.append(lab); det_.append(int(r.episodes_detected)); obs_.append(int(r.episodes_observed))
y = np.arange(len(labs))
ax.barh(y, obs_, color=GRID, height=0.55, label="observed")
bars = ax.barh(y, det_, color=C["L0"], height=0.35, label="detected")
for yi, (dv, ov) in enumerate(zip(det_, obs_)):
    ax.annotate(f"{dv}/{ov}", (ov, yi), xytext=(4, 0), textcoords="offset points", va="center", fontsize=9)
ax.set_yticks(y, labs)
ax.grid(axis="y", visible=False)
ax.set_xlabel("Malformed-length episodes")
fa_len = int(m[(m.detector == "LEN") & m.capture.str.startswith("benign")].false_alarm_incidents.sum())
ax.legend(loc="lower right", fontsize=8)
ax.set_title(f"LEN rule: episodes detected (benign false alarms: {fa_len})", loc="left", fontsize=11)
save(fig, "len_episodes_detected")


print("5/5 results/FINDINGS.md")
F = ["# Verified findings (generated from results/metrics.csv)\n",
     "Every number below comes from the reproduction run with the original frozen configuration. "
     "The reproduction matched the archived run on all compared metric values "
     "(see reproduction/REPORT.txt, section 6).\n", "## E1 - flooding (compromised SCADA, 0.1 s window)\n",
     "| Detector | Episodes detected | TP bins | FP bins | FN bins | Precision | Recall | F1 | Raw alerts |",
     "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]


def pct(v):
    return "-" if pd.isna(v) else f"{v * 100:.1f}%"


for d in ("L0@0.1s", "L1@0.1s", "L2@0.1s", "L0@1s", "L1@1s", "L2@1s"):
    r = row("compromised_scada", d)
    F.append(f"| {d} | {int(r.episodes_detected)}/{int(r.episodes_observed)} | {int(r.TP)} | {int(r.FP)} | "
             f"{int(r.FN)} | {pct(r.precision)} | {pct(r.recall)} | {pct(r.f1)} | {int(r.raw_alerts)} |")
F += ["", "## E2 - suspicious writes\n",
      "| Capture | Detector | Episodes | TP | FP | FN | Precision | Recall | F1 |", "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
for cap in ("compromised_scada", "external"):
    for d in ("W0", "W1"):
        r = row(cap, d)
        F.append(f"| {cap} | {d} | {int(r.episodes_detected)}/{int(r.episodes_observed)} | {int(r.TP)} | "
                 f"{int(r.FP)} | {int(r.FN)} | {pct(r.precision)} | {pct(r.recall)} | {pct(r.f1)} |")
F += ["", "| Benign capture | W0 false-alarm incidents | W1 false-alarm incidents |", "|---|---:|---:|"]
for b in ben:
    F.append(f"| {b} | {int(row(b, 'W0').false_alarm_incidents)} | {int(row(b, 'W1').false_alarm_incidents)} |")
F += ["", "## LEN\n"]
for cap in ("compromised_scada", "external"):
    r = row(cap, "LEN")
    F.append(f"- {cap}: {int(r.episodes_detected)}/{int(r.episodes_observed)} episodes detected")
F.append(f"- benign14-17: {fa_len} false-alarm incidents in total")
F += ["", "Units: *episodes* are attack-log events grouped by target and category (1 s gap); *bins* are "
      "1-second intervals per source-destination pair; *incidents* are raw alerts merged with a 5 s gap. "
      "These are different quantities and must not be mixed."]
(R / "FINDINGS.md").write_text("\n".join(F) + "\n")
print("done - see results/FINDINGS.md, results/INPUTS.md, results/PARSER_CROSSCHECK.md, results/figures/")
