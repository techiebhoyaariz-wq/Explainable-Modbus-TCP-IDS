import csv
import glob
import hashlib
import json
import os
import sys
from datetime import datetime


# small helpers for demo.sh
#   counts     ALERTS_DIR OUT.json         count the alerts per detector and save them
#   check      ALERTS_DIR EXPECTED.json    same counts as when the demo was prepared?
#   compare    SLICE_DIR FULL_DIR CODE     is every alert from the demo slice also in the full run?
#   provenance OUT.md FILE [FILE ...]      write down the SHA-256 of the files used


def rows(path):
    with open(path, newline="") as f:
        text = f.read()
    if not text.strip():
        return []
    return list(csv.DictReader(text.splitlines()))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def detector_counts(folder):
    out = {}
    for p in sorted(glob.glob(os.path.join(folder, "*_raw.csv"))):
        name = os.path.basename(p)[:-len("_raw.csv")]

        # file names are <capture>_<detector>_raw.csv, so cut off the capture part
        for code in ("_LEN", "_L0", "_L1", "_L2", "_W0", "_W1"):
            k = name.find(code)
            if k >= 0:
                name = name[k + 1:].replace("_at_", "@")
                break

        out[name] = len(rows(p))
    return out


def counts(folder, out):
    c = detector_counts(folder)
    with open(out, "w") as f:
        json.dump(c, f, indent=2, sort_keys=True)
    print(json.dumps(c, sort_keys=True))
    return 0


def check(folder, expected_file):
    got = detector_counts(folder)
    expected = json.load(open(expected_file))

    ok = True
    for k in sorted(set(got) | set(expected)):
        if got.get(k) != expected.get(k):
            print(f"{k}: expected {expected.get(k)}, got {got.get(k)}")
            ok = False

    if ok:
        print("alert counts match")
    return 0 if ok else 1


def compare(slice_dir, full_dir, code):
    # frame numbers are different in the slice, so match on src, dst and time instead
    def keys(folder):
        files = glob.glob(os.path.join(folder, f"*_{code}_raw.csv"))
        if not files:
            return set()
        return {(r["src"], r["dst"], round(float(r["trigger_start_ts"]), 3)) for r in rows(files[0])}

    s = keys(slice_dir)
    f = keys(full_dir)
    extra = s - f

    print(f"{code}: {len(s)} alerts in the demo slice, {len(s & f)} of them also in the full run")
    for e in sorted(extra):
        print("  only in the slice:", e)

    return 1 if extra else 0


def provenance(out, files):
    with open(out, "w") as f:
        f.write(f"Made {datetime.now():%Y-%m-%d %H:%M} from these files:\n\n")
        for p in files:
            f.write(f"{sha256(p)}  {os.path.basename(p)}\n")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: evidence.py counts|check|compare|provenance ...")

    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "counts":
        sys.exit(counts(*args))
    elif cmd == "check":
        sys.exit(check(*args))
    elif cmd == "compare":
        sys.exit(compare(*args))
    elif cmd == "provenance":
        sys.exit(provenance(args[0], args[1:]))
    else:
        sys.exit(f"unknown command {cmd}")
