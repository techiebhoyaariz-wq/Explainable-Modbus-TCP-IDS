import argparse
import json
import os

from . import rules
from .extract import extract


# python run.py extract | calibrate | detect | experiment


def main():
    ap = argparse.ArgumentParser(prog="modbus_ids")
    sp = ap.add_subparsers(dest="cmd", required=True)

    e = sp.add_parser("extract")
    e.add_argument("pcap")
    e.add_argument("out_prefix")
    e.add_argument("--port", type=int, default=502)

    c = sp.add_parser("calibrate")
    c.add_argument("prefixes", nargs="+")
    c.add_argument("--out", required=True)

    d = sp.add_parser("detect")
    d.add_argument("prefix")
    d.add_argument("--config", required=True)
    d.add_argument("--outdir", required=True)

    x = sp.add_parser("experiment")
    x.add_argument("spec")
    x.add_argument("--recalibrate", action="store_true")

    a = ap.parse_args()

    if a.cmd == "extract":
        extract(a.pcap, a.out_prefix, port=a.port)

    elif a.cmd == "calibrate":
        print(json.dumps(rules.calibrate(a.prefixes, a.out), indent=2))

    elif a.cmd == "detect":
        cfg = json.load(open(a.config))
        os.makedirs(a.outdir, exist_ok=True)
        base = os.path.basename(a.prefix)
        for name, al in rules.run_all(a.prefix, cfg).items():
            inc = rules.merge_incidents(al) if len(al) else al
            safe = name.replace("@", "_at_")
            al.to_csv(os.path.join(a.outdir, f"{base}_{safe}_raw.csv"), index=False)
            inc.to_csv(os.path.join(a.outdir, f"{base}_{safe}_incidents.csv"), index=False)
            print(f"{name:10s} raw alerts {len(al):5d} | incidents {len(inc):4d}")

    elif a.cmd == "experiment":
        from .experiment import run
        res, meta, _ = run(a.spec, a.recalibrate)
        cols = ["capture", "detector", "TP", "FP", "FN", "TN", "UNC", "precision", "recall",
                "episodes_observed", "episodes_detected", "raw_alerts", "incidents", "false_alarms_per_hour"]
        print(res[[c for c in cols if c in res.columns]].to_string(index=False))


if __name__ == "__main__":
    main()
