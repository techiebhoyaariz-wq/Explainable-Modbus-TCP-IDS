import json
import os
import sys
from datetime import datetime


# writes Suricata rules using the same thresholds as my IDS (config/frozen_config.json)
#   python3 scripts/make_suricata_rules.py config/frozen_config.json suricata/
#
# two things I found out by testing with Suricata 7.0.3:
#  - a "pass" rule on Modbus stops Suricata checking the rest of the connection,
#    so the normal writes are allowed with byte_test checks instead
#  - Suricata thresholds count per second, so my 0.1 s windows become 1 s here


def main(config_path, outdir):
    cfg = json.load(open(config_path))
    os.makedirs(outdir, exist_ok=True)

    flood = int(cfg["rate"]["L2"]["1.0"])           # same as L2 at 1 s
    burst = int(cfg["write_burst"]["threshold"])

    # writes that happen in normal traffic, per device and function code
    normal = {}
    for dst, fc, addr in cfg["known_writes"]:
        normal.setdefault(dst, {}).setdefault(int(fc), set()).add(int(addr))

    header = [f"# made {datetime.now():%Y-%m-%d} by scripts/make_suricata_rules.py from {os.path.basename(config_path)}",
              "# needs the Modbus parser turned on: app-layer.protocols.modbus.enabled: yes", ""]

    rules = list(header)

    # W1: a write to an address that isn't written in normal traffic
    # byte 7 of the message is the function code, bytes 8-9 the address
    sid = 1000210
    for dst in sorted(normal):
        for fc in (5, 6, 15, 16):
            addresses = sorted(normal[dst].get(fc, []))
            checks = "".join(f"byte_test:2,!=,{a},8; " for a in addresses)
            if addresses:
                what = f"address not in {addresses}"
            else:
                what = "function never written to this device"

            rules.append(f'alert tcp any any -> {dst} 502 (msg:"MB-WRITE-001 Unusual Modbus write FC{fc} to {dst} ({what})"; '
                         f'flow:to_server,established; content:"|{fc:02x}|"; offset:7; depth:1; {checks}'
                         f'classtype:misc-attack; priority:1; sid:{sid}; rev:1;)')
            sid += 1

    # W1: any write to a device that never gets written to normally
    devices = ",".join(sorted(normal))
    rules.append(f'alert modbus any any -> ![{devices}] 502 (msg:"MB-WRITE-001 Unusual Modbus write to a device never written in calibration"; '
                 f'flow:to_server,established; modbus: access write; classtype:misc-attack; priority:1; sid:1000201; rev:1;)')

    # W1: FC5 can only be 0x0000 or 0xFF00
    rules.append('alert tcp any any -> any 502 (msg:"MB-WRITE-001 Illegal FC5 coil value (not 0x0000 or 0xFF00)"; '
                 'flow:to_server,established; content:"|05|"; offset:7; depth:1; byte_test:2,!=,0,10; '
                 'byte_test:2,!=,65280,10; classtype:misc-attack; priority:1; sid:1000202; rev:1;)')

    # W1: too many writes
    rules.append(f'alert modbus any any -> any 502 (msg:"MB-WRITE-001 Modbus write burst (>= {burst} writes per second)"; '
                 f'flow:to_server,established; modbus: access write; threshold: type both, track by_src, count {burst}, seconds 1; '
                 f'classtype:misc-attack; priority:1; sid:1000203; rev:1;)')

    # L2: flood (Suricata's keyword can only count reads or writes, the floods in the dataset are reads)
    rules.append(f'alert modbus any any -> any 502 (msg:"MB-FLOOD-001 Modbus read-request flood (>= {flood} requests per second)"; '
                 f'flow:to_server,established; modbus: access read; threshold: type both, track by_src, count {flood}, seconds 1; '
                 f'classtype:attempted-dos; priority:1; sid:1000101; rev:1;)')

    # LEN: Suricata's own Modbus parser already spots these
    rules.append('alert modbus any any -> any any (msg:"MB-LEN-001 Malformed Modbus message (invalid length)"; '
                 'app-layer-event:modbus.invalid_length; classtype:protocol-command-decode; priority:2; sid:1000301; rev:1;)')
    rules.append('alert modbus any any -> any any (msg:"MB-LEN-001 Malformed Modbus message (protocol id not 0)"; '
                 'app-layer-event:modbus.invalid_protocol_id; classtype:protocol-command-decode; priority:2; sid:1000302; rev:1;)')

    with open(os.path.join(outdir, "modbus-ids.rules"), "w") as f:
        f.write("\n".join(rules) + "\n")

    # W0 baseline, every write, only for comparing
    baseline = header + ['alert modbus any any -> any 502 (msg:"MB-WRITE-000 Modbus write request"; flow:to_server,established; '
                         'modbus: access write; classtype:misc-activity; priority:3; sid:1000200; rev:1;)']
    with open(os.path.join(outdir, "modbus-ids-baseline.rules"), "w") as f:
        f.write("\n".join(baseline) + "\n")

    print(f"wrote {outdir}/modbus-ids.rules and modbus-ids-baseline.rules (flood >= {flood}/s, write burst >= {burst}/s)")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "suricata")
