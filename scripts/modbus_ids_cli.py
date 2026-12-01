"""modbus-ids: command-line front end for the Modbus/TCP IDS.

It does not change any detection logic. `extract` and `detect` call the project's own
`run.py`; this file adds what an analyst expects from a security tool:

  * timestamped log lines on stderr, results on stdout
  * alerts exported as Suricata-style fast.log (one line per alert) and eve.json
    (one JSON object per line, ready for a SIEM)
  * rule metadata: signature ID, priority, classification, ATT&CK for ICS technique
  * --format table|fast|json, exit codes (0 ok, 1 error, 2 bad usage)

Only the Python standard library is used here, so `alerts` works even without the
project's packages installed.
"""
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION = "1.0"
CODES = ("LEN", "L0", "L1", "L2", "W0", "W1")          # longest-first matters for LEN vs L0
DISPLAY = ("L0", "L1", "L2", "W0", "W1", "LEN")        # order rules are listed in
DEFAULT_META = os.path.join(ROOT, "config", "rule_metadata.json")


# --------------------------------------------------------------------------- output helpers
def _colour(code):
    use = sys.stderr.isatty() and "NO_COLOR" not in os.environ
    return (lambda s: f"\033[{code}m{s}\033[0m") if use else (lambda s: s)


LEVELS = {"INFO": _colour("32"), "WARN": _colour("33"), "ERROR": _colour("31")}


def _out_colour(code):
    use = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    return (lambda s: f"\033[{code}m{s}\033[0m") if use else (lambda s: s)


SEV_COLOUR = {1: _out_colour("1;31"), 2: _out_colour("33"), 3: _out_colour("36")}
DIM, BOLD = _out_colour("2"), _out_colour("1")
QUIET = False


def log(level, component, msg):
    if QUIET and level == "INFO":
        return
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"{stamp} {LEVELS[level](f'{level:<5}')} {component:<8} {msg}", file=sys.stderr)


def die(component, msg, code=1):
    log("ERROR", component, msg)
    sys.exit(code)


def short(p):
    """path relative to the project if it's inside it, else as given"""
    p = os.path.abspath(p)
    return os.path.relpath(p, ROOT) if p.startswith(ROOT + os.sep) else p


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- alerts
def load_meta(path):
    with open(path) as f:
        return json.load(f)["rules"]


def code_of(filename):
    """paul_demo_L2_at_0.1s_raw.csv -> ('L2', 'L2@0.1s')"""
    stem = os.path.basename(filename)[:-len("_raw.csv")]
    for c in CODES:
        for suffix in (f"_{c}_at_0.1s", f"_{c}_at_1s", f"_{c}"):
            if stem.endswith(suffix):
                return c, suffix[1:].replace("_at_", "@")
    return None, stem


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        text = f.read()
    return list(csv.DictReader(text.splitlines())) if text.strip() else []


def load_alerts(alert_dir, meta):
    """All raw alerts in a folder, with rule metadata attached, sorted by time."""
    files = sorted(glob.glob(os.path.join(alert_dir, "*_raw.csv")))
    if not files:
        die("alerts", f"no *_raw.csv alert files in {alert_dir}")
    per_rule, alerts = {}, []
    stems = {os.path.basename(p)[:-len("_raw.csv")][:-len(code_of(p)[1].replace("@", "_at_")) - 1]
             for p in files if code_of(p)[0]}
    for p in files:
        code, name = code_of(p)
        if code is None:
            continue
        if len(stems) > 1:      # several captures in one folder: say which one
            name = os.path.basename(p)[:-len("_raw.csv") - len(name.replace("@", "_at_")) - 1] + ":" + name
        rows = read_csv(p)
        per_rule[name] = (code, len(rows), rows)
        m = meta.get(code, {})
        for r in rows:
            attack = list(m.get("attack", []))
            if "write burst" in r.get("explanation", ""):
                attack += m.get("attack_if_burst", [])
            alerts.append(dict(r, _code=code, _name=name, _meta=m, _attack=attack,
                               _ts=float(r.get("trigger_start_ts") or 0)))
    alerts.sort(key=lambda a: a["_ts"])
    return per_rule, alerts


def fcs(a):
    try:
        d = json.loads(a.get("function_codes") or "{}")
    except ValueError:
        return {}
    return {int(k): v for k, v in d.items()}


def fast_line(a):
    """Suricata fast.log layout."""
    m = a["_meta"]
    t = datetime.fromtimestamp(a["_ts"], timezone.utc).strftime("%m/%d/%Y-%H:%M:%S.%f")
    fc = ",".join(f"FC{k}" for k in sorted(fcs(a))) or "-"
    window = f" {a['_name'].split('@')[1]}" if "@" in a["_name"] else ""
    return (f"{t}  [**] [1:{m.get('sid', 0)}:{m.get('rev', 1)}] {m.get('name', a['_code'])} "
            f"{m.get('msg', '')} ({fc}{window}) [**] [Classification: {m.get('classification', '-')}] "
            f"[Priority: {m.get('priority', 3)}] {{TCP}} {a.get('src')} -> {a.get('dst')}")


def eve_record(a, alert_id=None):
    """Suricata EVE-style alert event, with the IDS's own evidence under modbus_ids."""
    m = a["_meta"]

    def num(k):
        v = a.get(k, "")
        try:
            f = float(v)
            return int(f) if f.is_integer() else f
        except (TypeError, ValueError):
            return v or None

    return {
        "timestamp": datetime.fromtimestamp(a["_ts"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000"),
        "event_type": "alert",
        "src_ip": a.get("src"), "dest_ip": a.get("dst"), "proto": "TCP", "app_proto": "modbus",
        "alert": {"action": "allowed", "gid": 1, "signature_id": m.get("sid"), "rev": m.get("rev"),
                  "signature": f"{m.get('name')} {m.get('msg')}", "category": m.get("classification"),
                  "severity": m.get("priority")},
        "modbus_ids": {
            "alert_id": alert_id, "rule": a["_name"], "detector": a.get("detector"), "window_s": num("window_s"),
            "observed": num("observed"), "expected": a.get("expected"), "unit": a.get("unit"),
            "events": num("events"), "function_codes": fcs(a),
            "first_frame": num("first_frame"), "last_frame": num("last_frame"),
            "end_timestamp": datetime.fromtimestamp(float(a.get("trigger_end_ts") or a["_ts"]),
                                                    timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000"),
            "mitre_attack_ics": a["_attack"], "baseline_rule": m.get("baseline", False),
            "explanation": a.get("explanation"),
        },
    }


def export(alert_dir, meta):
    per_rule, alerts = load_alerts(alert_dir, meta)
    fast_p, eve_p = os.path.join(alert_dir, "fast.log"), os.path.join(alert_dir, "eve.json")
    with open(fast_p, "w") as f:
        f.writelines(fast_line(a) + "\n" for a in alerts)
    with open(eve_p, "w") as f:
        f.writelines(json.dumps(eve_record(a, i)) + "\n" for i, a in enumerate(alerts, 1))
    return per_rule, alerts, fast_p, eve_p


SEV = {1: "critical", 2: "medium", 3: "info"}      # Suricata priority 1 / 2 / 3


def print_table(per_rule, alerts, meta, limit):
    w = max([9] + [len(n) for n in per_rule])
    print(f"{'RULE':<14} {'DETECTOR':<{w}} {'SEV':<8} {'ALERTS':>6}  {'FIRST SEEN (UTC)':<20} ATT&CK (ICS)")
    order = sorted(per_rule, key=lambda n: (DISPLAY.index(per_rule[n][0]) if per_rule[n][0] in DISPLAY else 9, n))
    for name in order:
        code, n, rows = per_rule[name]
        m = meta.get(code, {})
        first = min((float(r["trigger_start_ts"]) for r in rows), default=None)
        first_s = datetime.fromtimestamp(first, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if first else "-"
        sev = SEV_COLOUR.get(m.get("priority"), str)(f"{SEV.get(m.get('priority'), '-'):<8}") if n else f"{SEV.get(m.get('priority'), '-'):<8}"
        print(f"{m.get('name', code):<14} {name:<{w}} {sev} {n:>6}  "
              f"{first_s:<20} {', '.join(m.get('attack', [])) or '-'}")
    if alerts and limit:
        print(f"\n{'TIME (UTC)':<26} {'RULE':<14} {'SOURCE':<15}    {'DESTINATION':<15} OBSERVED / EXPECTED")
        for a in alerts[:limit]:
            t = datetime.fromtimestamp(a["_ts"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
            obs = f"{a.get('observed')} {a.get('unit', '')}".strip()
            exp = a.get("expected", "")
            exp = exp if len(exp) <= 28 else exp[:25] + "..."
            print(f"{t:<26} {a['_meta'].get('name', a['_code']):<14} {a.get('src'):<15} -> "
                  f"{a.get('dst'):<15} {obs} / {exp}")
        if len(alerts) > limit:
            print(f"... {len(alerts) - limit} more (use --limit 0 for a summary only, or --format fast for all)")


def print_detail(alerts, per_rule_n):
    """Full evidence for the first N alerts of each rule (like `describe` in other tools)."""
    seen = {}
    width = max(60, min(shutil.get_terminal_size((110, 20)).columns, 130) - 18)
    for a in alerts:
        k = (a["_name"].split(":")[0] if ":" in a["_name"] else "", a["_code"])   # one per rule (per capture)
        seen[k] = seen.get(k, 0) + 1
        if seen[k] > per_rule_n:
            continue
        m = a["_meta"]
        t0 = datetime.fromtimestamp(a["_ts"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
        where = f"  ({a['_name'].split(':')[0]})" if ":" in a["_name"] else ""
        print(f"{m.get('name', a['_code'])}  [1:{m.get('sid')}:{m.get('rev')}]  {m.get('msg')}{where}")
        rows = [("time (UTC)", t0), ("flow", f"{a.get('src')} -> {a.get('dst')} (TCP/502)"),
                ("severity", f"{SEV.get(m.get('priority'), '-')} ({m.get('classification')})"),
                ("observed", f"{a.get('observed')} {a.get('unit', '')}"), ("expected", a.get("expected")),
                ("function codes", ", ".join(f"FC{k} x{v}" for k, v in sorted(fcs(a).items())) or "-"),
                ("pcap frames", f"{a.get('first_frame')}-{a.get('last_frame')}  (Wireshark: frame.number == {a.get('first_frame')})"
                 if a.get("first_frame") not in ("", "-1", None) else "-"),
                ("att&ck (ics)", ", ".join(a["_attack"]) or "-"),
                ("explanation", a.get("explanation"))]
        for k, v in rows:
            lines = textwrap.wrap(str(v), width) or [""]
            print(f"  {k:<15} {lines[0]}")
            for extra in lines[1:]:
                print(f"  {'':<15} {extra}")
        print()


# --------------------------------------------------------------------------- commands
def run_project(args, logfile):
    """Run the project's own run.py; keep its output in a log file."""
    with open(logfile, "w") as out:
        p = subprocess.run([sys.executable, os.path.join(ROOT, "run.py")] + args,
                           stdout=out, stderr=subprocess.STDOUT, cwd=ROOT)
    return p.returncode


def cmd_extract(a):
    if not os.path.isfile(a.pcap):
        die("extract", f"capture not found: {a.pcap}")
    os.makedirs(os.path.dirname(os.path.abspath(a.prefix)), exist_ok=True)
    size = os.path.getsize(a.pcap) / 1e6
    log("INFO", "extract", f"reading {short(a.pcap)} ({size:.1f} MB)")
    t0 = time.time()
    rc = run_project(["extract", a.pcap, a.prefix], a.prefix + "_extract.log")
    if rc:
        die("extract", f"parser failed (exit {rc}); see {a.prefix}_extract.log")
    summ = {}
    for line in open(a.prefix + "_summary.txt"):
        if ":" in line:
            k, v = line.split(":", 1)
            summ[k.strip().lower()] = v.strip()
    pick = lambda *ks: next((summ[k] for k in ks if k in summ), "?")
    log("INFO", "extract", f"packets={pick('packets', 'total_packets')} modbus_packets={pick('modbus packets', 'tcp_port_modbus')} "
                           f"messages={pick('messages', 'decoded_messages')} requests={pick('requests')} "
                           f"responses={pick('responses')}")
    log("INFO", "extract", f"incomplete={pick('incomplete messages', 'flushed_incomplete_messages')} "
                           f"retransmissions={pick('retransmissions', 'retransmission_or_duplicate')} "
                           f"sequence_gaps={pick('sequence gaps', 'sequence_gap')} time={time.time() - t0:.1f}s")
    log("INFO", "extract", f"wrote {short(a.prefix)}_messages.csv, _packets.csv, _summary.txt")
    return 0


def cmd_detect(a):
    if not os.path.isfile(a.prefix + "_messages.csv"):
        die("detect", f"no {a.prefix}_messages.csv: run `modbus-ids extract` first")
    if not os.path.isfile(a.config):
        die("detect", f"config not found: {a.config}")
    cfg = json.load(open(a.config))
    log("INFO", "config", f"{short(a.config)} sha256={sha256(a.config)[:8]} "
                          f"(calibrated on {', '.join(os.path.basename(p) for p in cfg.get('calibration_inputs', [])) or '?'})")
    if not a.outdir:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        a.outdir = os.path.join(ROOT, "work", "runs", f"{stamp}_{os.path.basename(a.prefix)}")
    os.makedirs(a.outdir, exist_ok=True)
    for old in glob.glob(os.path.join(a.outdir, "*.csv")) + glob.glob(os.path.join(a.outdir, "*.log")) \
            + glob.glob(os.path.join(a.outdir, "eve.json")):
        os.remove(old)                    # never mix alerts from an older run into this one
    n_msgs = sum(1 for _ in open(a.prefix + "_messages.csv")) - 1
    log("INFO", "detect", f"{n_msgs:,} messages, rules L0 L1 L2 (0.1 s and 1 s windows), W0, W1, LEN")
    rc = run_project(["detect", a.prefix, "--config", a.config, "--outdir", a.outdir],
                     os.path.join(a.outdir, "detect.log"))
    if rc:
        die("detect", f"detection failed (exit {rc}); see {os.path.join(a.outdir, 'detect.log')}")
    meta = load_meta(a.meta)
    per_rule, alerts, fast_p, eve_p = export(a.outdir, meta)
    log("INFO", "detect", f"{len(alerts)} alerts -> {short(fast_p)}, {short(eve_p)}")
    run = {"run": os.path.basename(a.outdir), "finished_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "input_prefix": short(a.prefix), "config": short(a.config), "config_sha256": sha256(a.config),
           "rules_sha256": sha256(os.path.join(ROOT, "modbus_ids", "rules.py")), "alerts": len(alerts),
           "alerts_by_rule": {n: v[1] for n, v in per_rule.items()}}
    json.dump(run, open(os.path.join(a.outdir, "run.json"), "w"), indent=2)
    # Like a sensor: every run's alerts are also appended to one long-lived log for a SIEM.
    logdir = os.path.join(ROOT, "work", "logs")
    os.makedirs(logdir, exist_ok=True)
    with open(os.path.join(logdir, "eve.json"), "a") as out, open(eve_p) as src:
        for line in src:
            e = json.loads(line)
            e["modbus_ids"]["run"] = run["run"]
            out.write(json.dumps(e) + "\n")
    with open(os.path.join(logdir, "fast.log"), "a") as out, open(fast_p) as src:
        out.write(src.read())
    with open(os.path.join(ROOT, "work", "runs", "LATEST"), "w") if a.outdir.startswith(os.path.join(ROOT, "work", "runs")) \
            else open(os.devnull, "w") as f:
        f.write(a.outdir + "\n")
    log("INFO", "detect", f"run saved in {short(a.outdir)} (run.json); appended to work/logs/eve.json")
    if not QUIET:
        print_table(per_rule, alerts, meta, a.limit)
    return 0


def cmd_alerts(a):
    meta = load_meta(a.meta)
    per_rule, alerts = load_alerts(a.alert_dir, meta)
    if a.rule:
        want = {r.upper() for r in a.rule}
        keep = lambda name, code: code in want or name.upper() in want or meta.get(code, {}).get("name", "") in want
        per_rule = {n: v for n, v in per_rule.items() if keep(n, v[0])}
        alerts = [x for x in alerts if keep(x["_name"], x["_code"])]
    if a.format == "fast":
        sys.stdout.writelines(fast_line(x) + "\n" for x in alerts[:a.limit or None])
    elif a.format == "json":
        sys.stdout.writelines(json.dumps(eve_record(x, i)) + "\n" for i, x in enumerate(alerts[:a.limit or None], 1))
    elif a.format == "detail":
        print_detail(alerts, a.limit or 1)
    else:
        print_table(per_rule, alerts, meta, a.limit)
    return 0


def resolve_eve(src):
    """run directory, eve.json path, or 'latest' -> path of an eve.json"""
    if src == "latest":
        latest = os.path.join(ROOT, "work", "runs", "LATEST")
        if not os.path.isfile(latest):
            die("stream", "no runs yet: run `modbus-ids detect` first")
        src = open(latest).read().strip()
    p = os.path.join(src, "eve.json") if os.path.isdir(src) else src
    if not os.path.isfile(p):
        die("stream", f"no eve.json at {p}")
    return p


def read_eve(path):
    """Alert events from any EVE file: this tool's or Suricata's."""
    out = []
    for line in open(path):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event_type") == "alert":
            out.append(e)
    out.sort(key=lambda e: e.get("timestamp", ""))
    for i, e in enumerate(out, 1):
        e.setdefault("modbus_ids", {}).setdefault("alert_id", i)
        if e["modbus_ids"].get("alert_id") is None:
            e["modbus_ids"]["alert_id"] = i
    return out


def one_line(e):
    al, mi = e.get("alert", {}), e.get("modbus_ids", {})
    sev = al.get("severity", 3)
    t = e.get("timestamp", "")[:23].replace("T", " ")
    flow = f"{e.get('src_ip')} -> {e.get('dest_ip')}"
    if e.get("dest_port"):
        flow = f"{e.get('src_ip')}:{e.get('src_port')} -> {e.get('dest_ip')}:{e.get('dest_port')}"
    sig = al.get("signature", "")
    name, _, msg = sig.partition(" ")
    obs = f"  observed {mi['observed']} / expected {mi['expected']}" if mi.get("observed") is not None else ""
    obs = obs if len(obs) < 60 else obs[:57] + "..."
    tag = SEV_COLOUR.get(sev, str)(f"{SEV.get(sev, '?').upper():<8}")
    aid = DIM(f"#{int(mi.get('alert_id') or 0):04d}")
    return f"{aid}  {t:<23}  {tag}  {BOLD(f'{name:<13}')} {flow:<31}  {msg}{DIM(obs)}"


def cmd_stream(a):
    p = resolve_eve(a.source)
    events = read_eve(p)
    rank = {"critical": 1, "high": 1, "medium": 2, "info": 3, "low": 3}[a.min_severity]
    events = [e for e in events if e.get("alert", {}).get("severity", 3) <= rank]
    log("INFO", "stream", f"{len(events)} alerts from {short(p)} (severity >= {a.min_severity}), oldest first")
    counts = {}
    for e in events:
        print(one_line(e), flush=True)
        sev = e.get("alert", {}).get("severity", 3)
        counts[sev] = counts.get(sev, 0) + 1
        if a.delay:
            time.sleep(a.delay)
    print(DIM("-" * 40))
    print(f"{len(events)} alerts: " + ", ".join(SEV_COLOUR[k](f"{counts.get(k, 0)} {SEV[k]}") for k in (1, 2, 3)))
    print(DIM(f"inspect one:  modbus-ids show {a.source if a.source != 'latest' else 'latest'} <ID>"))
    return 0


def cmd_watch(a):
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import tui
    p = resolve_eve(a.source)
    run_dir = os.path.dirname(p) if os.path.isfile(os.path.join(os.path.dirname(p), "run.json")) else None
    src = "latest" if a.source == "latest" else short(a.source)
    return tui.run(p, run_dir, ROOT, speed=a.speed, once=a.once, read_eve=read_eve, show_src=src)


def cmd_show(a):
    p = resolve_eve(a.source)
    events = {e["modbus_ids"]["alert_id"]: e for e in read_eve(p)}
    if a.rule:      # first alert of each named rule, e.g. --rule MB-WRITE-001 MB-LEN-001
        ids = []
        for r in a.rule:
            hit = next((k for k, e in sorted(events.items()) if e.get("alert", {}).get("signature", "").startswith(r)), None)
            if hit is None:
                log("WARN", "show", f"no {r} alert in {short(p)}")
            else:
                ids.append(hit)
    else:
        ids = a.ids or sorted(events)[:1]
    for i in ids:
        e = events.get(int(i))
        if not e:
            die("show", f"no alert #{i} in {short(p)} (it has {len(events)})")
        al, mi = e.get("alert", {}), e.get("modbus_ids", {})
        sev = al.get("severity", 3)
        print(f"{BOLD(f'#{int(i):04d}')}  {SEV_COLOUR.get(sev, str)(SEV.get(sev, '?').upper())}  "
              f"{BOLD(al.get('signature', ''))}  [{al.get('gid', 1)}:{al.get('signature_id')}:{al.get('rev')}]")
        width = max(60, min(shutil.get_terminal_size((110, 20)).columns, 130) - 18)
        fcs_ = mi.get("function_codes") or {}
        rows = [("time (UTC)", e.get("timestamp", "").replace("T", " ")),
                ("flow", f"{e.get('src_ip')}{':' + str(e['src_port']) if e.get('src_port') else ''} -> "
                         f"{e.get('dest_ip')}{':' + str(e['dest_port']) if e.get('dest_port') else ''} ({e.get('proto')}/{e.get('app_proto', '-')})"),
                ("category", al.get("category")),
                ("observed", f"{mi.get('observed')} {mi.get('unit') or ''}" if "observed" in mi else None),
                ("expected", mi.get("expected")),
                ("function codes", ", ".join(f"FC{k} x{v}" for k, v in sorted(fcs_.items(), key=lambda kv: int(kv[0]))) or None),
                ("pcap frames", f"{mi.get('first_frame')}-{mi.get('last_frame')}  (Wireshark: frame.number == {mi.get('first_frame')})"
                 if mi.get("first_frame") not in (None, -1, "") else None),
                ("att&ck (ics)", ", ".join(mi.get("mitre_attack_ics") or []) or
                 ", ".join(v for m in (al.get("metadata") or {}).get("mitre_technique_id", []) for v in [m]) or None),
                ("run", mi.get("run") or os.path.basename(os.path.dirname(p))),
                ("explanation", mi.get("explanation"))]
        for k, v in rows:
            if v in (None, "", "None"):
                continue
            lines = textwrap.wrap(str(v), width) or [""]
            print(f"  {k:<15} {lines[0]}")
            for extra in lines[1:]:
                print(f"  {'':<15} {extra}")
        print()
    return 0


def cmd_rules(a):
    return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "make_suricata_rules.py"),
                           a.config, a.outdir]).returncode


def cmd_test(_a):
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"], cwd=ROOT).returncode


def main(argv=None):
    global QUIET
    ap = argparse.ArgumentParser(
        prog="modbus-ids", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Explainable Modbus/TCP intrusion detection (offline PCAP analysis).",
        epilog="examples:\n"
               "  modbus-ids extract capture.pcap work/cap/cap\n"
               "  modbus-ids detect work/cap/cap                 # saved as work/runs/<time>_cap/\n"
               "  modbus-ids watch                               # full-screen console (q quits, space pauses)\n"
               "  modbus-ids stream latest --delay 0.3           # watch alerts arrive, oldest first\n"
               "  modbus-ids show latest 4                       # full evidence for alert #4\n"
               "  modbus-ids stream suricata-out/eve.json        # works on Suricata's EVE output too\n"
               "  modbus-ids suricata-rules                      # Suricata ruleset from the same calibration\n\n"
               "every run writes fast.log, eve.json and run.json; alerts are also appended to work/logs/eve.json.")
    ap.add_argument("--version", action="version", version=f"modbus-ids {VERSION}")
    ap.add_argument("-q", "--quiet", action="store_true", help="only warnings and errors on stderr")
    sp = ap.add_subparsers(dest="cmd", metavar="COMMAND")
    sp.required = True
    e = sp.add_parser("extract", help="decode a PCAP into Modbus messages")
    e.add_argument("pcap"); e.add_argument("prefix", help="output prefix, e.g. work/demo/demo")
    d = sp.add_parser("detect", help="run every rule on extracted messages and export alerts")
    d.add_argument("prefix")
    d.add_argument("--config", default=os.path.join(ROOT, "config", "frozen_config.json"))
    d.add_argument("--outdir", help="where to write this run (default: work/runs/<UTC time>_<capture>/)")
    d.add_argument("--limit", type=int, default=10, help="alerts to list after the summary (default 10)")
    d.add_argument("--meta", default=DEFAULT_META, help=argparse.SUPPRESS)
    v = sp.add_parser("alerts", help="show alerts from a detect run")
    v.add_argument("alert_dir")
    v.add_argument("--format", choices=["table", "detail", "fast", "json"], default="table")
    v.add_argument("--rule", nargs="+", help="only these rules, e.g. LEN W1 or MB-LEN-001")
    v.add_argument("--limit", type=int, default=10, help="table: rows listed; detail: alerts per rule; fast/json: lines (0 = all)")
    v.add_argument("--meta", default=DEFAULT_META, help=argparse.SUPPRESS)
    st = sp.add_parser("stream", help="replay alerts one at a time, oldest first, coloured by severity")
    st.add_argument("source", nargs="?", default="latest", help="run folder, eve.json (ours or Suricata's), or 'latest'")
    st.add_argument("--delay", type=float, default=0.0, help="seconds between alerts (e.g. 0.3 to watch them arrive)")
    st.add_argument("--min-severity", choices=["critical", "medium", "info", "high", "low"], default="info")
    w = sp.add_parser("watch", help="full-screen console: replay a run with live stats and grouped alerts")
    w.add_argument("source", nargs="?", default="latest", help="run folder, eve.json (ours or Suricata's), or 'latest'")
    w.add_argument("--speed", type=float, default=5.0, help="capture seconds per real second (default 5; +/- while running)")
    w.add_argument("--once", action="store_true", help="no animation: print the final grouped summary and exit")
    sh = sp.add_parser("show", help="full evidence for one or more alerts by ID")
    sh.add_argument("source", help="run folder, eve.json, or 'latest'")
    sh.add_argument("ids", nargs="*", help="alert IDs as shown by `stream` (default: the first)")
    sh.add_argument("--rule", nargs="+", help="instead of IDs: the first alert of each rule, e.g. MB-LEN-001")
    r = sp.add_parser("suricata-rules", help="write a Suricata ruleset from the frozen calibration")
    r.add_argument("--config", default=os.path.join(ROOT, "config", "frozen_config.json"))
    r.add_argument("--outdir", default=os.path.join(ROOT, "suricata"))
    sp.add_parser("test", help="run the automated tests")
    a = ap.parse_args(argv)
    QUIET = a.quiet
    if getattr(a, "prefix", None):
        a.prefix = os.path.abspath(a.prefix)
    if getattr(a, "source", None) not in (None, "latest"):
        a.source = os.path.abspath(a.source)
    for k in ("outdir", "alert_dir", "config", "pcap"):
        if getattr(a, k, None):
            setattr(a, k, os.path.abspath(getattr(a, k)))
    return {"extract": cmd_extract, "detect": cmd_detect, "alerts": cmd_alerts, "stream": cmd_stream, "watch": cmd_watch,
            "show": cmd_show, "suricata-rules": cmd_rules, "test": cmd_test}[a.cmd](a)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:          # e.g. `modbus-ids alerts ... | head`
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
