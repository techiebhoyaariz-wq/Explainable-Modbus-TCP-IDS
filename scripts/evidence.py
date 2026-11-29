"""Small standard-library helpers used by demo.sh. Each sub-command does one job.

  counts     ALERTS_DIR OUT.json           count alerts per detector, save as JSON
  check      ALERTS_DIR EXPECTED.json      compare a fresh run with the saved counts
  compare    SLICE_DIR FULL_DIR CODE       are a detector's slice alerts all in the full run?
  collect    ROOT                          copy small, real E1/E2 result files into evidence/
  mlreport   OUT.md TRAIN_OUT FEATURES RECORDS RULES   write the Decision Tree results page
  provenance OUT.md FILE [FILE ...]        write SHA-256 + date for files used/created
"""
import csv
import glob
import hashlib
import json
import os
import shutil
import sys
from datetime import datetime


def rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        text = f.read()
    return list(csv.DictReader(text.splitlines())) if text.strip() else []


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def detector_counts(d):
    out = {}
    for p in sorted(glob.glob(os.path.join(d, "*_raw.csv"))):
        name = os.path.basename(p)[:-len("_raw.csv")]
        # strip the capture prefix: everything before the detector code
        for code in ("_LEN", "_L0", "_L1", "_L2", "_W0", "_W1"):
            k = name.find(code)
            if k >= 0:
                name = name[k + 1:].replace("_at_", "@")
                break
        out[name] = len(rows(p))
    return out


def cmd_counts(d, out):
    c = detector_counts(d)
    with open(out, "w") as f:
        json.dump(c, f, indent=2, sort_keys=True)
    print(json.dumps(c, sort_keys=True))


def cmd_check(d, expected):
    got, exp = detector_counts(d), json.load(open(expected))
    bad = {k: (exp.get(k), got.get(k)) for k in set(got) | set(exp) if exp.get(k) != got.get(k)}
    if bad:
        for k, (e, g) in sorted(bad.items()):
            print(f"  [DIFF] {k}: expected {e}, got {g}")
        return 1
    print("  [ OK ] alert counts match the counts saved when the demo was prepared: "
          + ", ".join(f"{k}={v}" for k, v in sorted(got.items()) if v))
    return 0


def cmd_compare(slice_dir, full_dir, code):
    def keyset(d):
        p = glob.glob(os.path.join(d, f"*_{code}_raw.csv"))
        # frame numbers differ between the slice and the full file, timestamps do not
        return {(r["src"], r["dst"], round(float(r["trigger_start_ts"]), 3))
                for r in rows(p[0])} if p else set()
    s, f = keyset(slice_dir), keyset(full_dir)
    extra = s - f
    print(f"  {code}: {len(s)} alert(s) in the demo slice, {len(s & f)} of them also in the full-capture run")
    if extra:
        print(f"  [WARN] {len(extra)} {code} alert(s) appear only in the slice (cut-edge effect):")
        for e in sorted(extra):
            print("        ", e)
        return 1
    return 0


# Verified reproduction copies first, then archives, then this project folder.
SEARCH = ["{h}/modbus-ids-reproduction", "{home}/modbus-data/run/modbus-ids-prototype",
          "{h}/Modbus-IDS-RESEARCH-ARCHIVE", "{root}",
          "{h}/Modbus-IDS-FINAL-SUBMISSION", "{h}/Modbus-IDS-FINAL-SUBMISSION-CLEAN"]
WANT = {  # evidence name -> relative paths to look for, first match wins
    "REPORT.txt": ["reproduction/REPORT.txt"],
    "metrics.csv": ["results/metrics.csv"],
    "RESULTS.md": ["results/RESULTS.md"],
    "FINDINGS.md": ["results/FINDINGS.md"],
    "PARSER_CROSSCHECK.md": ["results/PARSER_CROSSCHECK.md"],
    "INPUTS.md": ["results/INPUTS.md"],
    "run_metadata.json": ["results/run_metadata.json"],
}
ALERT_SAMPLES = ["compromised_scada_L2_at_0.1s_raw.csv", "compromised_scada_L0_at_0.1s_raw.csv",
                 "compromised_scada_W0_raw.csv", "compromised_scada_W1_raw.csv",
                 "compromised_scada_LEN_raw.csv", "external_W1_raw.csv", "external_LEN_raw.csv"]


def cmd_collect(root):
    home = os.path.expanduser("~")
    bases = [s.format(root=root, h=os.path.join(home, "h-drive"), home=home) for s in SEARCH]
    bases = [b for b in dict.fromkeys(bases) if os.path.isdir(b)]
    dst = os.path.join(root, "evidence", "original_experiment")
    os.makedirs(os.path.join(dst, "alert_samples"), exist_ok=True)
    log = []
    for name, rels in WANT.items():
        for b in bases:
            hit = next((os.path.join(b, r) for r in rels if os.path.isfile(os.path.join(b, r))), None)
            if hit:
                shutil.copy2(hit, os.path.join(dst, name))
                log.append((name, hit, sha256(hit)))
                break
        else:
            print(f"  [WARN] not found anywhere: {name}")
    for fn in ALERT_SAMPLES:
        for b in bases:
            p = os.path.join(b, "results", "alerts", fn)
            if os.path.isfile(p):
                rs = rows(p)
                out = os.path.join(dst, "alert_samples", fn)
                if rs:
                    with open(out, "w", newline="", encoding="utf-8") as f:
                        w = csv.DictWriter(f, fieldnames=list(rs[0].keys()))
                        w.writeheader()
                        w.writerows(rs[:20])      # first 20 rows only, unchanged
                else:
                    open(out, "w").close()
                log.append((f"alert_samples/{fn} (first 20 of {len(rs)} rows)", p, sha256(p)))
                break
    for b in bases:   # result charts (small PNGs), first folder that has them
        figs = sorted(glob.glob(os.path.join(b, "results", "figures", "*.png")))
        if figs:
            os.makedirs(os.path.join(dst, "figures"), exist_ok=True)
            for p in figs:
                shutil.copy2(p, os.path.join(dst, "figures", os.path.basename(p)))
                log.append((f"figures/{os.path.basename(p)}", p, sha256(p)))
            break
    with open(os.path.join(dst, "SOURCES.md"), "w") as f:
        f.write(f"# Where these files came from\n\nCopied by `./demo.sh prepare` on "
                f"{datetime.now():%Y-%m-%d %H:%M}. Nothing was edited; alert samples keep the first "
                f"20 rows of the original file. SHA-256 is of the ORIGINAL file.\n\n"
                "| file here | copied from | SHA-256 of original |\n|---|---|---|\n")
        for n, p, h in log:
            f.write(f"| {n} | `{p}` | `{h}` |\n")
    for n, p, _ in log:
        print(f"  [ OK ] {n:<45} <- {p}")
    return 0


def cmd_mlreport(out, train_output, features, records, rules_txt):
    text = open(train_output).read().strip()
    rules_text = open(rules_txt).read().rstrip()
    with open(out, "w") as f:
        f.write(f"""# Decision Tree feasibility experiment: results

**What this is:** a test of whether a small decision tree can learn a *readable rule* from
per-window traffic counts. **What it is not:** a validated attack detector.

The training labels are **provisional**. `train_decision_tree.py` labels a 0.1-second window
as 1 when `request_count >= 3` and 0 otherwise, then trains the tree on those labels. So the tree
can only re-learn that same threshold, and accuracy against these labels says nothing about real
attacks. Real labels would have to come from the dataset's attack logs, with training and testing
on different captures (`evaluate_decision_tree.py` is written for that, but no labelled
`TRAIN.csv`/`TEST.csv` exists yet).

## How it was run

```
./demo.sh ml
```
which runs, from a scratch folder on the local disk (`~/.cache/modbus-ids/ml_run/`):
1. `ml_experiments/decision_tree_experiment.py`: reads `modbus_records.csv` (output of my
   original parser) and writes `ml_features.csv` (per source, destination and 0.1 s window:
   request, write and read counts).
2. `ml_experiments/train_decision_tree.py`: trains `DecisionTreeClassifier(max_depth=3)` and
   prints the learned rules.

## Output (copied unchanged from the run on {datetime.now():%Y-%m-%d %H:%M})

```
{text}
```

## Learned rules (`decision_tree_rules.txt`)

```
{rules_text}
```

## Inputs

| file | SHA-256 |
|---|---|
| `{os.path.basename(records)}` | `{sha256(records)}` |
| `{os.path.basename(features)}` (generated) | `{sha256(features)}` |
""")
    print(f"  [ OK ] wrote {out}")


def cmd_provenance(out, files):
    with open(out, "w") as f:
        f.write(f"# Provenance\n\nWritten {datetime.now():%Y-%m-%d %H:%M} by `./demo.sh prepare`.\n\n"
                "| file | SHA-256 |\n|---|---|\n")
        for p in files:
            f.write(f"| `{p}` | `{sha256(p) if os.path.isfile(p) else 'missing'}` |\n")


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    fn = {"counts": cmd_counts, "check": cmd_check, "compare": cmd_compare,
          "collect": cmd_collect, "mlreport": cmd_mlreport}.get(cmd)
    if cmd == "provenance":
        sys.exit(cmd_provenance(args[0], args[1:]))
    sys.exit(fn(*args) or 0)
