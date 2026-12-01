import hashlib
import json
import os
import platform
import resource
import time

import pandas as pd
import scapy

from . import rules
from .evaluate import evaluate, episodes, load_logs, mark_observed


def sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def run(spec_path, recalibrate=False):
    # runs every detector on every capture in config/experiment.json and scores them
    t_start = time.time()
    spec = json.load(open(spec_path))
    os.makedirs("results/alerts", exist_ok=True)

    # stop straight away if a decoded capture is missing
    prefixes = spec["calibration"] + [c["prefix"] for c in spec["captures"]]
    missing = []
    for prefix in prefixes:
        for suffix in ("_messages.csv", "_packets.csv"):
            if not os.path.isfile(prefix + suffix):
                missing.append(prefix + suffix)
    if missing:
        raise SystemExit("Missing decoded captures (run extract on the PCAPs first):\n  " + "\n  ".join(missing))

    cfg_path = spec["frozen_config"]
    if recalibrate or not os.path.exists(cfg_path):
        cfg = rules.calibrate(spec["calibration"], cfg_path)
        print(f"calibrated on {spec['calibration']} -> {cfg_path}")

    cfg = json.load(open(cfg_path))
    cfg_hash = sha256(cfg_path)
    print(f"frozen config sha256 {cfg_hash}")

    rows, examples = [], {}

    for cap in spec["captures"]:
        t0 = time.time()
        prefix = cap["prefix"]
        pkts = rules.load_packets(prefix)
        eps = None

        if cap["kind"] == "attack":
            # attack episodes from the logs, and whether each one is really in the capture
            lr = load_logs(cap["logs"], pkts["ts"].min(), pkts["ts"].max())
            eps = mark_observed(episodes(lr), pkts, cap["attacker"])
            eps.assign(start_utc=pd.to_datetime(eps["start"], unit="s")).to_csv(
                f"results/episodes_{cap['name']}.csv", index=False)

        dets = rules.run_all(prefix, cfg)

        for name, al in dets.items():
            inc = rules.merge_incidents(al) if len(al) else al
            safe = name.replace("@", "_at_")

            al.to_csv(f"results/alerts/{cap['name']}_{safe}_raw.csv", index=False)
            if len(al):
                inc.to_csv(f"results/alerts/{cap['name']}_{safe}_incidents.csv", index=False)

            r = evaluate(name, al, inc, pkts, cap, eps)
            r["capture_note"] = cap.get("note", "")
            rows.append(r)

            if len(al) and (cap["name"], name) not in examples:
                examples[(cap["name"], name)] = al.iloc[0]["explanation"]

        print(f"{cap['name']}: {len(dets)} detectors in {time.time()-t0:.1f}s")

    res = pd.DataFrame(rows)
    res.to_csv("results/metrics.csv", index=False)

    # what was run, so the results can be traced back
    meta = dict(config_sha256=cfg_hash, python=platform.python_version(), pandas=pd.__version__,
                scapy=scapy.__version__, runtime_s=round(time.time() - t_start, 1),
                peak_rss_mb=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024),
                spec=spec)
    json.dump(meta, open("results/run_metadata.json", "w"), indent=2)
    json.dump({f"{k[0]} | {k[1]}": v for k, v in examples.items()},
              open("results/example_alerts.json", "w"), indent=2)

    return res, meta, cfg
