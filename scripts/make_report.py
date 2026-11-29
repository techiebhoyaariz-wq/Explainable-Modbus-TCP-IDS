"""Build results/RESULTS.md from results/metrics.csv (every number comes from the run)."""
import json
import pandas as pd

m = pd.read_csv("results/metrics.csv")
meta = json.load(open("results/run_metadata.json"))
cfg = json.load(open("config/frozen_config.json"))
ex = json.load(open("results/example_alerts.json"))
L = []
P = L.append


def fa(cap, det):
    r = m[(m.capture == cap) & (m.detector == det)].iloc[0]
    return f"{int(r.false_alarm_incidents)} ({r.false_alarms_per_hour:.2f}/h)"


def epi(cap, det):
    r = m[(m.capture == cap) & (m.detector == det)].iloc[0]
    return f"{int(r.episodes_detected)}/{int(r.episodes_observed)}"


def bins(cap, det):
    r = m[(m.capture == cap) & (m.detector == det)].iloc[0]
    pr = "-" if pd.isna(r.precision) else f"{r.precision:.3f}"
    rc = "-" if pd.isna(r.recall) else f"{r.recall:.3f}"
    return f"TP {r.TP} / FP {r.FP} / FN {r.FN} (P {pr}, R {rc})"


P("# Results - Modbus TCP explainable detection prototype\n")
P(f"Generated from `results/metrics.csv`. Frozen config SHA-256 `{meta['config_sha256']}`; "
  f"Python {meta['python']}, pandas {meta['pandas']}, Scapy {meta['scapy']}; "
  f"detection + evaluation runtime {meta['runtime_s']} s, peak memory {meta['peak_rss_mb']} MB.\n")
P("Calibration: benign `scada-hmi` file 13 only "
  f"({cfg['calibration_requests']:,} requests, {cfg['calibration_hours']} h). Thresholds = calibration maximum + 1:\n")
P("| Detector | Feature | Threshold (0.1 s) | Threshold (1 s) |")



for k, name in [("L0", "all TCP packets"), ("L1", "TCP data packets"), ("L2", "Modbus requests")]:
    P(f"| {k} | {name} | {cfg['rate'][k]['0.1']} | {cfg['rate'][k]['1.0']} |")
P(f"| W1 | write burst | {cfg['write_burst']['threshold']} per 0.1 s | - |\n")
P("Benign test files: **16 and 17 are clean** (never inspected before this run); 15 was run once in "
  "audit Test C at 1 s; **14 is not leakage-free** (its false alarms motivated the 0.1 s window).\n")

P(" E1 - Query flooding: does Modbus parsing beat generic traffic rates?\n")
P("| Detector | Clean benign 16 | Clean benign 17 | Benign 15 | Benign 14 (seen) | Compromised SCADA floods | External floods |")

for d in ["L0@0.1s", "L1@0.1s", "L2@0.1s", "L0@1s", "L1@1s", "L2@1s"]:
    P(f"| {d} | {fa('benign16', d)} | {fa('benign17', d)} | {fa('benign15', d)} | {fa('benign14', d)} | "
      f"{epi('compromised_scada', d)} episodes | {epi('external', d)} episodes |")
P("\nBenign columns: false-alarm incidents (per hour). Attack columns: flood episodes detected / observed on the wire.\n")
P("Bin-level (1 s bins, compromised SCADA): " + "; ".join(f"**{d}** {bins('compromised_scada', d)}"
                                                          for d in ["L0@0.1s", "L1@0.1s", "L2@0.1s"]) + "\n")

P("E2 - Suspicious writes: does protocol context reduce false alarms?\n")
P("| Detector | Clean benign 16 | Clean benign 17 | Benign 15 | Benign 14 | Compromised SCADA brute force | External brute force |")


for d in ["W0", "W1"]:
    P(f"| {d} | {fa('benign16', d)} | {fa('benign17', d)} | {fa('benign15', d)} | {fa('benign14', d)} | "
      f"{epi('compromised_scada', d)} episodes | {epi('external', d)} episodes |")
P("\nBin-level: " + "; ".join(f"**{c} {d}** {bins(c, d)}" for c in ["compromised_scada", "external"] for d in ["W0", "W1"]) + "\n")

P("Specification rule - malformed length (MB-LEN-001)\n")
P("| Capture | Episodes detected / observed | Bins | Benign false alarms (all 4 files) |")

tot = int(m[(m.detector == 'LEN') & m.capture.str.startswith('benign')].false_alarm_incidents.sum())
for c in ["compromised_scada", "external"]:
    P(f"| {c} | {epi(c, 'LEN')} | {bins(c, 'LEN')} | {tot} |")

P("\n## Alert volume (compromised SCADA)\n")
P("| Detector | Raw alerts | Incidents (5 s merge) |")


for d in ["L1@0.1s", "L2@0.1s", "W0", "W1", "LEN"]:
    r = m[(m.capture == "compromised_scada") & (m.detector == d)].iloc[0]
    P(f"| {d} | {int(r.raw_alerts)} | {int(r.incidents)} |")

P("\n## Example alerts (verbatim)\n")
for k in ["compromised_scada | L2@0.1s", "compromised_scada | W1", "external | LEN", "benign17 | L0@0.1s"]:
    if k in ex:
        P(f"- **{k}**: {ex[k]}")
open("results/RESULTS.md", "w").write("\n".join(L) + "\n")
print("\n".join(L))
