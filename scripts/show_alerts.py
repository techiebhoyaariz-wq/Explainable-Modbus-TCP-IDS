"""Print IDS alerts as short, readable cards (standard library only).

    python3 scripts/show_alerts.py work/demo/alerts
    python3 scripts/show_alerts.py evidence/ied10_full_run_alerts --label "SAVED"

It reads the *_raw.csv files that `run.py detect` writes, one per detector, and shows
how many alerts each detector raised plus the first few alerts in full, including the
explanation text. Empty files (a detector that raised nothing) are reported as 0.
"""
import argparse
import csv
import os
import sys
import textwrap
from datetime import datetime

ORDER = ["L0", "L1", "L2", "W0", "W1", "LEN"]          # print detectors in this order
WHAT = {
    "L0": "all TCP packets to port 502 per window (generic baseline)",
    "L1": "TCP packets carrying data per window (generic baseline)",
    "L2": "decoded Modbus requests per window (Modbus-aware)",
    "W0": "every write request (no-context baseline)",
    "W1": "unusual writes: unseen target, illegal value or burst",
    "LEN": "malformed Modbus length / protocol fields",
}


def detector_of(filename):
    # e.g. paul_demo_L2_at_0.1s_raw.csv -> ("L2", "L2@0.1s", "paul_demo")
    stem = filename[:-len("_raw.csv")]
    for code in sorted(ORDER, key=len, reverse=True):
        for suffix in (f"_{code}_at_0.1s", f"_{code}_at_1s", f"_{code}"):
            if stem.endswith(suffix):
                return code, suffix[1:].replace("_at_", "@"), stem[:-len(suffix)]
    return "?", stem, ""


def read_rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        text = f.read()
    if not text.strip():
        return []                                    # detector wrote an empty file
    return list(csv.DictReader(text.splitlines()))  # header-only file -> []


def card(r, width):
    get = lambda k: (r.get(k) or "").strip()
    lines = [
        f"  rule        : {get('rule_id')} ({get('detector')})",
        f"  time (UTC)  : {get('start_utc')}  ->  {get('end_utc')}",
        f"  devices     : {get('src')}  ->  {get('dst')}",
        f"  observed    : {get('observed')} {get('unit')}",
        f"  expected    : {get('expected')}",
    ]
    if get("function_codes") not in ("", "{}"):
        lines.append(f"  func. codes : {get('function_codes')}")
    if get("first_frame") not in ("", "-1"):
        lines.append(f"  PCAP frames : {get('first_frame')} to {get('last_frame')}  (Wireshark: frame.number == N)")
    lines.append("  explanation :")
    lines += textwrap.wrap(get("explanation"), width - 6, initial_indent="      ", subsequent_indent="      ")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("alerts_dir")
    ap.add_argument("--show", type=int, default=2, help="alerts to print in full per detector (default 2)")
    ap.add_argument("--only", nargs="*", help="only these detectors, e.g. --only LEN W0")
    ap.add_argument("--label", default="", help="text for the header, e.g. LIVE or SAVED")
    a = ap.parse_args(argv)

    if not os.path.isdir(a.alerts_dir):
        print(f"No alerts folder at {a.alerts_dir}", file=sys.stderr)
        return 1
    files = sorted(f for f in os.listdir(a.alerts_dir) if f.endswith("_raw.csv"))
    if not files:
        print(f"No *_raw.csv alert files in {a.alerts_dir}", file=sys.stderr)
        return 1

    found, captures = [], {detector_of(f)[2] for f in files}
    for f in files:
        code, name, capture = detector_of(f)
        if a.only and code not in a.only:
            continue
        if len(captures) > 1:                 # several captures in one folder: say which
            name = f"{capture} {name}"
        found.append((capture, ORDER.index(code) if code in ORDER else 99, name, code, f,
                      read_rows(os.path.join(a.alerts_dir, f))))
    found.sort()
    found = [x[1:] for x in found]

    newest = max(os.path.getmtime(os.path.join(a.alerts_dir, f)) for f in files)
    width = 96
    print("=" * width)
    print(f" ALERTS {a.label}".rstrip())
    print(f" folder : {a.alerts_dir}")
    print(f" files written at {datetime.fromtimestamp(newest):%Y-%m-%d %H:%M:%S} (local time)")
    print("=" * width)
    w = max([10] + [len(x[1]) for x in found])
    print(f" {'detector':<{w}} {'alerts':>7}   what it counts")
    for _, name, code, _, rows in found:
        print(f" {name:<{w}} {len(rows):>7}   {WHAT.get(code, '')}")
    for _, name, code, f, rows in found:
        if not rows or a.show <= 0:
            continue
        print("\n" + "-" * width)
        print(f" {name}: first {min(a.show, len(rows))} of {len(rows)} alert(s)   [{f}]")
        print("-" * width)
        for r in rows[:a.show]:
            print(card(r, width))
            print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
