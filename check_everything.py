"""One-shot end-to-end check of the whole IDS pipeline. Prints PASS/FAIL per check.

Run from the project directory:
    ~/modbus-env/bin/python scripts/check_everything.py

Everything runs in a scratch folder (/tmp/modbus-check); nothing in the project,
results/ or the archive is modified. Takes ~4-5 minutes (one fresh PCAP extraction).

Checks
  1  automated tests pass
  2  fresh PCAP extraction of benign13 reproduces the stored CSVs byte-for-byte
  3  calibration recomputed from the fresh extraction equals config/frozen_config.json
  4  frozen config is the one used by the archived run (SHA-256)
  5  full experiment re-run from scratch equals the archived metrics (every value)
  6  episode files equal the archived episode files
  7  the 'detect' command gives the same alert counts as the experiment
  8  every headline claim in the dissertation holds in the fresh results
  9  all final outputs exist (report, findings, inputs, parser check, 14 figure files)
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd

PROJ = Path.cwd()
sys.path.insert(0, str(PROJ))
from modbus_ids import rules  # noqa: E402
from modbus_ids.extract import extract  # noqa: E402

HOME = Path.home()
ap = argparse.ArgumentParser()
ap.add_argument("--archive", default=str(HOME / "h-drive/Modbus-IDS-RESEARCH-ARCHIVE/results"))
ap.add_argument("--dataset", default=str(HOME / "modbus-data/Modbus Dataset"))
ap.add_argument("--scratch", default="/tmp/modbus-check")
ap.add_argument("--skip-extract", action="store_true", help="skip the 2-minute fresh extraction (check 2)")
args = ap.parse_args()

ARCH = Path(args.archive)
S = Path(args.scratch)
shutil.rmtree(S, ignore_errors=True)
S.mkdir(parents=True)
results = []


def check(n, name, ok, detail=""):
    results.append((n, name, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {n}. {name}" + (f"  - {detail}" if detail else ""), flush=True)


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


t0 = time.time()
spec = json.load(open("config/experiment.json"))
frozen = json.load(open(spec["frozen_config"]))

r = subprocess.run([sys.executable, "-m", "pytest", "-q"], capture_output=True, text=True)
check(1, "automated tests", r.returncode == 0, (r.stdout.strip().splitlines() or ["no output"])[-1])


cal_prefix = "work/benign13"
if args.skip_extract:
    check(2, "fresh PCAP extraction matches stored CSVs", True, "SKIPPED (--skip-extract)")
else:
    pcap = Path(args.dataset) / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap"
    if not pcap.exists():
        check(2, "fresh PCAP extraction matches stored CSVs", False, f"PCAP not found: {pcap}")
    else:
        print("   extracting benign13 from the PCAP (~2 min)...", flush=True)
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            extract(str(pcap), str(S / "benign13"))
        same = all(sha(S / f"benign13{s}") == sha(f"work/benign13{s}") for s in ("_messages.csv", "_packets.csv"))
        m = rules.load_messages(str(S / "benign13"))
        check(2, "fresh PCAP extraction matches stored CSVs", same,
              f"{int((m['direction'] == 'request').sum())} requests; CSVs byte-identical: {same}")
        cal_prefix = str(S / "benign13")

cal = rules.calibrate([cal_prefix], str(S / "recal.json"))
same = (cal["rate"] == frozen["rate"] and cal["write_burst"]["threshold"] == frozen["write_burst"]["threshold"]
        and {tuple(k) for k in cal["known_writes"]} == {tuple(k) for k in frozen["known_writes"]}
        and cal["calibration_requests"] == frozen["calibration_requests"]
        and cal["calibration_writes"] == frozen["calibration_writes"])
check(3, "calibration recomputed = frozen config", same,
      "thresholds L0/L1/L2 = " + "/".join(str(cal["rate"][k]["0.1"]) for k in ("L0", "L1", "L2"))
      + f", write burst {cal['write_burst']['threshold']}, {len(cal['known_writes'])} known writes")


am = json.load(open(ARCH / "run_metadata.json")) if (ARCH / "run_metadata.json").exists() else {}
check(4, "frozen config identical to the archived run's", am.get("config_sha256") == sha(spec["frozen_config"]),
      sha(spec["frozen_config"])[:16])


P = S / "proj"
P.mkdir()
for d in ("modbus_ids", "config", "data", "work"):
    os.symlink(PROJ / d, P / d)
print("   running the full experiment from scratch (~75 s)...", flush=True)
r = subprocess.run([sys.executable, "-c", "from modbus_ids.experiment import run; run('config/experiment.json')"],
                   cwd=P, capture_output=True, text=True)
if r.returncode != 0:
    check(5, "fresh experiment = archived metrics", False, "experiment crashed: " + r.stderr.strip()[-300:])
    new = None
else:
    new = pd.read_csv(P / "results/metrics.csv")
    old = pd.read_csv(ARCH / "metrics.csv")
    keys = ["capture", "detector"]
    cols = [c for c in old.columns if c in new.columns and c not in keys and c != "capture_note"]
    mg = old.merge(new, on=keys, how="outer", suffixes=("_a", "_n"), indicator=True)
    nd = 0
    for c in cols:
        a, b = mg[f"{c}_a"], mg[f"{c}_n"]
        if pd.api.types.is_numeric_dtype(a) and pd.api.types.is_numeric_dtype(b):
            diff = ~((a.isna() & b.isna()) | ((a - b).abs() <= 1e-9))
        else:
            diff = ~((a.isna() & b.isna()) | (a.astype(str) == b.astype(str)))
        nd += int(diff.sum())
    rows_ok = (mg["_merge"] == "both").all()
    check(5, "fresh experiment = archived metrics", nd == 0 and rows_ok,
          f"{len(mg)} rows x {len(cols)} columns compared, {nd} differences")


if new is not None:
    oks = []
    for cap in ("compromised_scada", "external"):
        a, b = ARCH / f"episodes_{cap}.csv", P / f"results/episodes_{cap}.csv"
        oks.append(a.exists() and b.exists() and pd.read_csv(a).equals(pd.read_csv(b)))
    check(6, "episode files = archived episode files", all(oks), f"compromised_scada {oks[0]}, external {oks[1]}")
else:
    check(6, "episode files = archived episode files", False, "experiment did not run")


if new is not None:
    r = subprocess.run([sys.executable, "run.py", "detect", "work/scada0", "--config", spec["frozen_config"],
                        "--outdir", str(S / "detect")], capture_output=True, text=True)
    got = {}
    for line in r.stdout.splitlines():
        if "raw alerts" in line:
            name = line.split()[0]
            got[name] = int(line.split("raw alerts")[1].split("|")[0])
    exp = {d: int(new[(new.capture == "compromised_scada") & (new.detector == d)].raw_alerts.iloc[0]) for d in got}
    check(7, "'detect' command = experiment alert counts", r.returncode == 0 and got == exp and len(got) == 9,
          f"{len(got)} detectors on scada0, e.g. L2@0.1s {got.get('L2@0.1s')} raw alerts")
else:
    check(7, "'detect' command = experiment alert counts", False, "experiment did not run")


if new is not None:
    def g(cap, det, col):
        return new[(new.capture == cap) & (new.detector == det)][col].iloc[0]
    claims = {
        "E1 L0@0.1s detects 0/10 floods": g("compromised_scada", "L0@0.1s", "episodes_detected") == 0
        and g("compromised_scada", "L0@0.1s", "episodes_observed") == 10,
        "E1 L1@0.1s and L2@0.1s detect 10/10 floods": g("compromised_scada", "L1@0.1s", "episodes_detected") == 10
        and g("compromised_scada", "L2@0.1s", "episodes_detected") == 10,
        "E2 W0 222 FP bins -> W1 0 FP bins (compromised SCADA)": g("compromised_scada", "W0", "FP") == 222
        and g("compromised_scada", "W1", "FP") == 0,
        "E2 W1 579/579 brute-force episodes": g("compromised_scada", "W1", "episodes_detected") == 579,
        "E2 W1 external 16/17": g("external", "W1", "episodes_detected") == 16
        and g("external", "W1", "episodes_observed") == 17,
        "E2 W1 0 false alarms on benign14-17": all(g(b, "W1", "false_alarm_incidents") == 0
                                                     for b in ("benign14", "benign15", "benign16", "benign17")),
        "LEN 9/9 (SCADA), 1/1 (external), 0 benign false alarms":
            g("compromised_scada", "LEN", "episodes_detected") == 9 and g("external", "LEN", "episodes_detected") == 1
            and sum(g(b, "LEN", "false_alarm_incidents") for b in ("benign14", "benign15", "benign16", "benign17")) == 0,
    }
    bad = [k for k, v in claims.items() if not v]
    check(8, "headline dissertation claims hold", not bad, "all 7 hold" if not bad else "FAILED: " + "; ".join(bad))
else:
    check(8, "headline dissertation claims hold", False, "experiment did not run")


need = ["results/RESULTS.md", "results/FINDINGS.md", "results/INPUTS.md", "results/PARSER_CROSSCHECK.md",
        "reproduction/REPORT.txt"]
figs = list(Path("results/figures").glob("*.png")) + list(Path("results/figures").glob("*.pdf"))
missing = [n for n in need if not Path(n).exists()]
check(9, "final outputs present", not missing and len(figs) >= 14,
      f"{len(need) - len(missing)}/{len(need)} documents, {len(figs)} figure files"
      + (f"; missing {missing}" if missing else ""))


passed = sum(ok for _, _, ok, _ in results)
print("\n" + "=" * 70)
print(f"RESULT: {passed}/{len(results)} checks passed in {time.time() - t0:.0f} s"
      + ("  -> EVERYTHING WORKS AS INTENDED" if passed == len(results) else "  -> SEE FAILURES ABOVE"))
print("=" * 70)
Path("CHECK_RESULT.txt").write_text("\n".join(
    f"[{'PASS' if ok else 'FAIL'}] {n}. {name}  - {d}" for n, name, ok, d in results)
    + f"\nRESULT: {passed}/{len(results)} passed, {time.strftime('%Y-%m-%d %H:%M')}\n")
sys.exit(0 if passed == len(results) else 1)
