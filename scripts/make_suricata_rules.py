"""Generate a Suricata ruleset from the frozen calibration (standard library only).

    python3 scripts/make_suricata_rules.py config/frozen_config.json suricata/

Writes
  suricata/modbus-ids.rules           deployable rules: unusual writes (allow-list), illegal
                                      FC5 values, write bursts, request floods, malformed length
  suricata/modbus-ids-baseline.rules  W0 baseline (every write), for comparison

The same numbers as the Python IDS are used: thresholds and the list of normal writes come
from config/frozen_config.json, so both engines are calibrated on the same benign capture.

What Suricata can and cannot express (checked with Suricata 7.0.3; details in suricata/README.md):
  * Suricata counts Modbus addresses from 1, so wire address 13 is written `address 14`.
  * Suricata thresholds count in whole seconds: the 1 s thresholds carry over exactly; the
    0.1 s windows do not (1 s is used, and the rule message says so).
  * `threshold: type both` raises at most one alert per source per second once the count is
    reached, so a flood gives one alert per second, not one per packet.
  * The flood rule counts READ requests (`modbus: access read`); Suricata's modbus keyword
    cannot express "read or write". The dataset's query floods are reads.
  * A `pass` rule on Modbus switches off inspection for the rest of the connection in
    Suricata 7, so the allow-list is written as explicit address checks instead.
  * The allow-list and FC5 value checks read the first Modbus message in a TCP segment;
    the Python IDS checks every stacked message.
"""
import json
import os
import sys
from datetime import datetime

SID = {"W0": 1000200, "W1": 1000201, "W1_VALUE": 1000202, "W1_BURST": 1000203,
       "L2": 1000101, "LEN": 1000301, "PROTO": 1000302}
COILS, HOLDING = {5, 15}, {6, 16}


def meta(*attack):
    m = ["created_at " + datetime.now().strftime("%Y_%m_%d"), "project modbus_ids"]
    m += [f"mitre_technique_id {t}" for t in attack]
    return "metadata: " + ", ".join(m) + ";"


def main(cfg_path, outdir):
    cfg = json.load(open(cfg_path))
    os.makedirs(outdir, exist_ok=True)
    l2 = int(cfg["rate"]["L2"]["1.0"])          # alert when count in 1 s >= l2
    burst = int(cfg["write_burst"]["threshold"])
    known = cfg.get("known_writes", [])
    hdr = (f"# Generated {datetime.now():%Y-%m-%d %H:%M} from {os.path.basename(cfg_path)} "
           f"(calibrated on {', '.join(os.path.basename(p) for p in cfg.get('calibration_inputs', []))}).\n"
           "# Needs: app-layer.protocols.modbus.enabled: yes   (see suricata/README.md)\n")
    rules, rev = [hdr], 1
    # Allow-list as explicit checks (a Suricata `pass` rule on Modbus switches off inspection
    # for the rest of the connection, which would hide attacks that follow a normal write).
    rules.append("# --- MB-WRITE-001 (W1): writes to a (device, function, address) never seen in calibration ---")
    by_dst = {}
    for dst, fc, addr in known:
        by_dst.setdefault(dst, {}).setdefault(int(fc), set()).add(int(addr))
    n = 0
    for dst in sorted(by_dst):
        for fc in (5, 6, 15, 16):
            addrs = sorted(by_dst[dst].get(fc, ()))
            tests = "".join(f"byte_test:2,!=,{a},8; " for a in addrs)
            what = (f"address not in {addrs}" if addrs else "function never written to this device")
            rules.append(f'alert tcp any any -> {dst} 502 (msg:"MB-WRITE-001 Unusual Modbus write FC{fc} to {dst} ({what})"; '
                         f'flow:to_server,established; content:"|{fc:02x}|"; offset:7; depth:1; {tests}'
                         f'classtype:misc-attack; priority:1; {meta("T0855")} sid:{1000210 + n}; rev:{rev};)')
            n += 1
    others = ",".join(sorted(by_dst))
    dst_sel = f"![{others}]" if others else "any"
    rules += [
        f'alert modbus any any -> {dst_sel} 502 (msg:"MB-WRITE-001 Unusual Modbus write to a device never written in calibration"; '
        f'flow:to_server,established; modbus: access write; classtype:misc-attack; priority:1; {meta("T0855")} sid:{SID["W1"]}; rev:{rev};)',
        f'alert tcp any any -> any 502 (msg:"MB-WRITE-001 Illegal FC5 coil value (not 0x0000 or 0xFF00)"; '
        f'flow:to_server,established; content:"|05|"; offset:7; depth:1; byte_test:2,!=,0,10; '
        f'byte_test:2,!=,65280,10; classtype:misc-attack; priority:1; {meta("T0855")} sid:{SID["W1_VALUE"]}; rev:{rev};)',
        f'alert modbus any any -> any 502 (msg:"MB-WRITE-001 Modbus write burst (>= {burst} writes per second)"; '
        f'flow:to_server,established; modbus: access write; threshold: type both, track by_src, count {burst}, seconds 1; '
        f'classtype:misc-attack; priority:1; {meta("T0806")} sid:{SID["W1_BURST"]}; rev:{rev};)',
        "",
        "# --- MB-FLOOD-001 (L2): Modbus requests per second at or above the benign maximum + 1 ---",
        f'alert modbus any any -> any 502 (msg:"MB-FLOOD-001 Modbus read-request flood (>= {l2} requests per second)"; '
        f'flow:to_server,established; modbus: access read; threshold: type both, track by_src, count {l2}, seconds 1; '
        f'classtype:attempted-dos; priority:1; {meta("T0814")} sid:{SID["L2"]}; rev:{rev};)',
        "",
        "# --- MB-LEN-001 (LEN): Suricata's own Modbus decoder events ---",
        f'alert modbus any any -> any any (msg:"MB-LEN-001 Malformed Modbus message (invalid length)"; '
        f'app-layer-event:modbus.invalid_length; classtype:protocol-command-decode; priority:2; {meta()} sid:{SID["LEN"]}; rev:{rev};)',
        f'alert modbus any any -> any any (msg:"MB-LEN-001 Malformed Modbus message (protocol id not 0)"; '
        f'app-layer-event:modbus.invalid_protocol_id; classtype:protocol-command-decode; priority:2; {meta()} sid:{SID["PROTO"]}; rev:{rev};)',
    ]
    open(os.path.join(outdir, "modbus-ids.rules"), "w").write("\n".join(rules) + "\n")
    base = [hdr, "# W0 baseline: every write (the no-context comparison point).",
            f'alert modbus any any -> any 502 (msg:"MB-WRITE-000 Modbus write request"; flow:to_server,established; '
            f'modbus: access write; classtype:misc-activity; priority:3; {meta()} sid:{SID["W0"]}; rev:{rev};)']
    open(os.path.join(outdir, "modbus-ids-baseline.rules"), "w").write("\n".join(base) + "\n")
    print(f"wrote {outdir}/modbus-ids.rules ({len(known)} allow-listed writes, flood >= {l2}/s, burst >= {burst}/s) "
          f"and {outdir}/modbus-ids-baseline.rules")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "suricata")
