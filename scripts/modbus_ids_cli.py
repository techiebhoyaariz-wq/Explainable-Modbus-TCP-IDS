import argparse
import csv
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import textwrap
import time
from datetime import datetime, timezone


# ./modbus-ids  (see ./modbus-ids --help)
# extract and detect use my modbus_ids package, the rest only read the saved alerts


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

META = json.load(open(os.path.join(ROOT, "config", "rule_metadata.json")))["rules"]
CODES = ("LEN", "L0", "L1", "L2", "W0", "W1")
SEV = {1: "critical", 2: "medium", 3: "info"}

# colours only in a terminal
COLOUR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
SEV_COLOUR = {1: "1;31", 2: "33", 3: "36"}     # red, yellow, cyan


def paint(code, text):
    return f"\033[{code}m{text}\033[0m" if COLOUR else text


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def utc(ts, fmt="%Y-%m-%d %H:%M:%S.%f"):
    return datetime.fromtimestamp(ts, timezone.utc).strftime(fmt)


def short(path):
    # path inside the project -> relative path, easier to read
    path = os.path.abspath(path)
    return os.path.relpath(path, ROOT) if path.startswith(ROOT + os.sep) else path


def number(v):
    try:
        f = float(v)
        return int(f) if f.is_integer() else f
    except (TypeError, ValueError):
        return v or None


# ---- reading the alert CSVs from rules.py

def rule_of(filename):
    # demo_L2_at_0.1s_raw.csv -> ("L2", "L2@0.1s")
    stem = os.path.basename(filename)[:-len("_raw.csv")]
    for c in CODES:
        for end in (f"_{c}_at_0.1s", f"_{c}_at_1s", f"_{c}"):
            if stem.endswith(end):
                return c, end[1:].replace("_at_", "@")
    return None, stem


def load_alerts(folder):
    # every alert in a folder, oldest first, plus how many each rule raised
    files = sorted(glob.glob(os.path.join(folder, "*_raw.csv")))
    if not files:
        sys.exit(f"no alert files (*_raw.csv) in {folder}")

    per_rule = {}
    alerts = []
    for p in files:
        code, name = rule_of(p)
        if code is None:
            continue

        with open(p, newline="") as f:
            text = f.read()
        rows = list(csv.DictReader(text.splitlines())) if text.strip() else []
        per_rule[name] = (code, len(rows))

        for r in rows:
            r["_code"] = code
            r["_name"] = name
            r["_ts"] = float(r["trigger_start_ts"])
            alerts.append(r)

    alerts.sort(key=lambda a: a["_ts"])
    return per_rule, alerts


def attack_ids(a):
    m = META[a["_code"]]
    ids = list(m.get("attack", []))
    if "write burst" in a.get("explanation", ""):
        ids += m.get("attack_if_burst", [])
    return ids


def fast_line(a):
    # same layout as Suricata's fast.log
    m = META[a["_code"]]
    return (f"{utc(a['_ts'], '%m/%d/%Y-%H:%M:%S.%f')}  [**] [1:{m['sid']}:{m['rev']}] {m['name']} {m['msg']} [**] "
            f"[Classification: {m['classification']}] [Priority: {m['priority']}] {{TCP}} {a['src']} -> {a['dst']}")


def eve_event(a, alert_id):
    # same layout as Suricata's eve.json, my own evidence goes under "modbus_ids"
    m = META[a["_code"]]
    try:
        fcs = {int(k): v for k, v in json.loads(a.get("function_codes") or "{}").items()}
    except ValueError:
        fcs = {}

    return {
        "timestamp": utc(a["_ts"], "%Y-%m-%dT%H:%M:%S.%f+0000"),
        "event_type": "alert",
        "src_ip": a["src"],
        "dest_ip": a["dst"],
        "proto": "TCP",
        "app_proto": "modbus",
        "alert": {"action": "allowed", "gid": 1, "signature_id": m["sid"], "rev": m["rev"],
                  "signature": f"{m['name']} {m['msg']}", "category": m["classification"],
                  "severity": m["priority"]},
        "modbus_ids": {
            "alert_id": alert_id,
            "rule": a["_name"],
            "detector": a.get("detector"),
            "window_s": number(a.get("window_s")),
            "observed": number(a.get("observed")),
            "expected": a.get("expected"),
            "unit": a.get("unit"),
            "events": number(a.get("events")),
            "function_codes": fcs,
            "first_frame": number(a.get("first_frame")),
            "last_frame": number(a.get("last_frame")),
            "end_timestamp": utc(float(a.get("trigger_end_ts") or a["_ts"]), "%Y-%m-%dT%H:%M:%S.%f+0000"),
            "mitre_attack_ics": attack_ids(a),
            "baseline_rule": m.get("baseline", False),
            "explanation": a.get("explanation"),
        },
    }


def print_summary(per_rule):
    print(f"{'rule':<14} {'detector':<10} {'severity':<9} {'alerts':>6}")

    order = sorted(per_rule, key=lambda n: ("L0", "L1", "L2", "W0", "W1", "LEN").index(per_rule[n][0]))
    for name in order:
        code, n = per_rule[name]
        m = META[code]
        sev = f"{SEV[m['priority']]:<9}"
        if n:
            sev = paint(SEV_COLOUR[m["priority"]], sev)
        print(f"{m['name']:<14} {name:<10} {sev} {n:>6}")


# ---- reading eve.json (mine or Suricata's)

def find_eve(source):
    # a run folder, an eve.json, or "latest"
    if source == "latest":
        latest = os.path.join(ROOT, "work", "runs", "LATEST")
        if not os.path.isfile(latest):
            sys.exit("no runs yet, run ./modbus-ids detect first")
        source = open(latest).read().strip()

    path = os.path.join(source, "eve.json") if os.path.isdir(source) else source
    if not os.path.isfile(path):
        sys.exit(f"no eve.json at {path}")
    return path


def read_eve(path):
    events = []
    for line in open(path):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event_type") == "alert":
            events.append(e)

    events.sort(key=lambda e: e.get("timestamp", ""))

    # Suricata's alerts don't have my alert IDs, so number them
    for i, e in enumerate(events, 1):
        e.setdefault("modbus_ids", {})
        if e["modbus_ids"].get("alert_id") is None:
            e["modbus_ids"]["alert_id"] = i
    return events


# ---- commands

def cmd_extract(a):
    from modbus_ids.extract import extract

    if not os.path.isfile(a.pcap):
        sys.exit(f"can't find {a.pcap}")
    os.makedirs(os.path.dirname(os.path.abspath(a.prefix)), exist_ok=True)

    print(f"decoding {short(a.pcap)} ({os.path.getsize(a.pcap) / 1e6:.1f} MB)")
    extract(a.pcap, a.prefix)


def cmd_detect(a):
    from modbus_ids import rules

    if not os.path.isfile(a.prefix + "_messages.csv"):
        sys.exit(f"no {a.prefix}_messages.csv, run ./modbus-ids extract first")
    cfg = json.load(open(a.config))

    # every run gets its own folder so nothing is overwritten
    if not a.outdir:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        a.outdir = os.path.join(ROOT, "work", "runs", f"{stamp}_{os.path.basename(a.prefix)}")
    os.makedirs(a.outdir, exist_ok=True)

    base = os.path.basename(a.prefix)
    for name, al in rules.run_all(a.prefix, cfg).items():
        safe = name.replace("@", "_at_")
        al.to_csv(os.path.join(a.outdir, f"{base}_{safe}_raw.csv"), index=False)
        inc = rules.merge_incidents(al) if len(al) else al
        inc.to_csv(os.path.join(a.outdir, f"{base}_{safe}_incidents.csv"), index=False)

    # same alerts again as fast.log and eve.json
    per_rule, alerts = load_alerts(a.outdir)
    with open(os.path.join(a.outdir, "fast.log"), "w") as f:
        for al in alerts:
            f.write(fast_line(al) + "\n")
    with open(os.path.join(a.outdir, "eve.json"), "w") as f:
        for i, al in enumerate(alerts, 1):
            f.write(json.dumps(eve_event(al, i)) + "\n")

    # what was run, so it can be checked later
    run = {
        "run": os.path.basename(a.outdir),
        "finished_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "input_prefix": short(a.prefix),
        "config": short(a.config),
        "config_sha256": sha256(a.config),
        "rules_sha256": sha256(os.path.join(ROOT, "modbus_ids", "rules.py")),
        "alerts": len(alerts),
        "alerts_by_rule": {n: v[1] for n, v in per_rule.items()},
    }
    json.dump(run, open(os.path.join(a.outdir, "run.json"), "w"), indent=2)

    runs = os.path.join(ROOT, "work", "runs")
    if a.outdir.startswith(runs):
        with open(os.path.join(runs, "LATEST"), "w") as f:
            f.write(a.outdir + "\n")

    print_summary(per_rule)
    print(f"{len(alerts)} alerts saved in {short(a.outdir)} (fast.log, eve.json, run.json)")


def cmd_alerts(a):
    folder = os.path.dirname(find_eve("latest")) if a.folder == "latest" else a.folder
    per_rule, alerts = load_alerts(folder)
    print_summary(per_rule)
    print(f"{len(alerts)} alerts")


def cmd_stream(a):
    # one line per alert, oldest first
    events = read_eve(find_eve(a.source))
    counts = {1: 0, 2: 0, 3: 0}

    for e in events:
        al, mi = e.get("alert", {}), e.get("modbus_ids", {})
        sev = al.get("severity", 3)
        counts[sev] = counts.get(sev, 0) + 1

        line = (f"#{int(mi['alert_id']):04d}  {e.get('timestamp', '')[:23].replace('T', ' ')}  "
                f"{paint(SEV_COLOUR.get(sev, '0'), f'{SEV.get(sev, sev):<8}')}  {al.get('signature', '')}  "
                f"{e.get('src_ip')} -> {e.get('dest_ip')}")
        if mi.get("observed") is not None:
            line += f"  (observed {mi['observed']})"
        print(line, flush=True)

        if a.delay:
            time.sleep(a.delay)

    print(f"{len(events)} alerts: {counts[1]} critical, {counts[2]} medium, {counts[3]} info")


def cmd_watch(a):
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import tui

    path = find_eve(a.source)
    folder = os.path.dirname(path)
    run_dir = folder if os.path.isfile(os.path.join(folder, "run.json")) else None
    tui.run(path, run_dir, ROOT, a.speed, a.once, read_eve, "latest" if a.source == "latest" else short(a.source))


def cmd_show(a):
    # everything about one alert
    path = find_eve(a.source)
    events = {e["modbus_ids"]["alert_id"]: e for e in read_eve(path)}

    if a.rule:
        # the first alert of each rule asked for
        ids = []
        for r in a.rule:
            first = next((i for i, e in sorted(events.items()) if e["alert"]["signature"].startswith(r)), None)
            if first is None:
                print(f"no {r} alert in {short(path)}")
            else:
                ids.append(first)
    else:
        ids = [int(i) for i in a.ids] or sorted(events)[:1]

    width = max(60, min(shutil.get_terminal_size((110, 20)).columns, 130) - 20)

    for i in ids:
        if i not in events:
            sys.exit(f"no alert #{i} (there are {len(events)})")
        e = events[i]
        al, mi = e["alert"], e["modbus_ids"]
        sev = al.get("severity", 3)

        print(f"#{i:04d}  {paint(SEV_COLOUR.get(sev, '0'), SEV.get(sev, sev).upper())}  {al.get('signature')}")

        fcs = ", ".join(f"FC{k} x{v}" for k, v in sorted((mi.get("function_codes") or {}).items(),
                                                         key=lambda kv: int(kv[0])))
        frames = None
        if mi.get("first_frame") not in (None, -1, ""):
            frames = f"{mi['first_frame']}-{mi['last_frame']}  (in Wireshark: frame.number == {mi['first_frame']})"

        rows = [
            ("time (UTC)", e.get("timestamp", "").replace("T", " ")),
            ("flow", f"{e.get('src_ip')} -> {e.get('dest_ip')}"),
            ("observed", f"{mi['observed']} {mi.get('unit') or ''}" if mi.get("observed") is not None else None),
            ("expected", mi.get("expected")),
            ("function codes", fcs),
            ("pcap frames", frames),
            ("att&ck for ics", ", ".join(mi.get("mitre_attack_ics") or [])),
            ("explanation", mi.get("explanation")),
        ]
        for label, value in rows:
            if not value:
                continue
            lines = textwrap.wrap(str(value), width)
            print(f"  {label:<16}{lines[0]}")
            for more in lines[1:]:
                print(f"  {'':<16}{more}")
        print()


def cmd_suricata_rules(a):
    subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "make_suricata_rules.py"), a.config, a.outdir])


def cmd_test(a):
    sys.exit(subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"], cwd=ROOT).returncode)


def main():
    ap = argparse.ArgumentParser(prog="modbus-ids", description="Modbus/TCP intrusion detection on PCAP files")
    sp = ap.add_subparsers(dest="cmd", required=True)

    p = sp.add_parser("extract", help="decode a PCAP into Modbus messages")
    p.add_argument("pcap")
    p.add_argument("prefix", help="where to save, e.g. work/cap/cap")

    p = sp.add_parser("detect", help="run every rule and save the alerts")
    p.add_argument("prefix")
    p.add_argument("--config", default=os.path.join(ROOT, "config", "frozen_config.json"))
    p.add_argument("--outdir", help="default: work/runs/<time>_<capture>/")

    p = sp.add_parser("alerts", help="alerts per rule for a run")
    p.add_argument("folder", nargs="?", default="latest")

    p = sp.add_parser("stream", help="list the alerts one by one, oldest first")
    p.add_argument("source", nargs="?", default="latest", help="run folder, eve.json, or latest")
    p.add_argument("--delay", type=float, default=0, help="seconds between alerts")

    p = sp.add_parser("watch", help="full screen console that replays a run")
    p.add_argument("source", nargs="?", default="latest", help="run folder, eve.json, or latest")
    p.add_argument("--speed", type=float, default=5.0, help="capture seconds per real second")
    p.add_argument("--once", action="store_true", help="just print the summary")

    p = sp.add_parser("show", help="full evidence for an alert")
    p.add_argument("source", help="run folder, eve.json, or latest")
    p.add_argument("ids", nargs="*", help="alert numbers (default: the first)")
    p.add_argument("--rule", nargs="+", help="first alert of these rules, e.g. MB-LEN-001")

    p = sp.add_parser("suricata-rules", help="write the Suricata rules from the frozen thresholds")
    p.add_argument("--config", default=os.path.join(ROOT, "config", "frozen_config.json"))
    p.add_argument("--outdir", default=os.path.join(ROOT, "suricata"))

    sp.add_parser("test", help="run the tests")

    a = ap.parse_args()
    for k in ("prefix", "config", "outdir", "pcap"):
        if getattr(a, k, None):
            setattr(a, k, os.path.abspath(getattr(a, k)))

    commands = {"extract": cmd_extract, "detect": cmd_detect, "alerts": cmd_alerts, "stream": cmd_stream,
                "watch": cmd_watch, "show": cmd_show, "suricata-rules": cmd_suricata_rules, "test": cmd_test}
    commands[a.cmd](a)


if __name__ == "__main__":
    main()
