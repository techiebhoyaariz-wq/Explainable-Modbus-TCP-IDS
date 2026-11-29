# Running the same detection in Suricata

`modbus-ids.rules` in this folder is generated from `config/frozen_config.json`, so Suricata
uses the same calibration as my Python IDS: the same benign maximum for floods and write
bursts, and the same list of writes that occur in normal traffic.

```bash
./modbus-ids suricata-rules        # (re)generate suricata/*.rules from the frozen config
```

| File | Contents |
|---|---|
| `modbus-ids.rules` | MB-WRITE-001 (unusual writes, illegal FC5 values, write bursts), MB-FLOOD-001 (request floods), MB-LEN-001 (malformed length / protocol id) |
| `modbus-ids-baseline.rules` | MB-WRITE-000: every write. The no-context baseline, for comparison |

## Run on a capture

```bash
mkdir -p out
TZ=UTC suricata -r capture.pcap -S suricata/modbus-ids.rules -l out -k none \
    --set app-layer.protocols.modbus.enabled=yes --set stream.reassembly.depth=0
./modbus-ids stream out/eve.json          # same alert view as my own runs
./modbus-ids show out/eve.json 3
```

- `app-layer.protocols.modbus.enabled=yes`: Suricata's Modbus parser is off by default.
- `stream.reassembly.depth=0`: Modbus connections stay open for hours; the default depth
  would stop inspecting them after the first megabyte.
- `TZ=UTC`: Suricata writes local time; UTC keeps timestamps comparable with mine.
- `-k none`: don't drop packets because of checksums (captures often have offloaded ones).

On a live network the same rules go into the sensor's `suricata.yaml` (`rule-files:`), with
the Modbus parser enabled the same way; `eve.json` then goes to the SIEM as usual.

## What carries over exactly, and what doesn't

Checked with Suricata 7.0.3:

| My rule | In Suricata | Difference |
|---|---|---|
| W1 unseen (device, function, address) | one rule per device and write function, with a `byte_test` per address seen in calibration | checks the first Modbus message in a TCP segment; my parser checks every stacked message |
| W1 illegal FC5 value | `byte_test` on the value (not 0x0000 / 0xFF00) | first message in a segment only |
| W1 write burst (0.1 s) | `threshold: type both`, 1 s | Suricata counts whole seconds |
| L2 request flood | `modbus: access read` + `threshold: type both`, 1 s | counts read requests only (the keyword can't say "read or write"); the dataset's floods are reads |
| LEN | Suricata's own `modbus.invalid_length` / `invalid_protocol_id` decoder events | Suricata's decoder, not mine |
| W0 every write | `modbus: access write` | same |

Two things I found by testing rather than from documentation:

- **Addresses are 1-based in Suricata's `modbus` keyword.** Wire address 13 only matches as
  `address 14`. The generator adds 1.
- **A `pass` rule on Modbus stops inspection of the whole connection**, so an allow-list made
  of pass rules hides any attack that comes after the first normal write. That's why the
  allow-list is explicit address checks instead.

## How it was tested

On two synthetic Modbus/TCP captures with a full TCP handshake (a normal one, and the same
traffic with injected attacks: FC5 writes with an illegal value to an unused coil, a request
flood, and a message with a false length field), using rules generated from a calibration on
the normal capture:

| Ruleset | Normal capture | Attack capture |
|---|---|---|
| `modbus-ids.rules` | 0 alerts | unusual write 5, illegal FC5 value 5, write burst 1, flood 3, malformed length 8 + protocol id 8 |
| `modbus-ids-baseline.rules` | 20 (every normal write) | 15 |

The malformed message makes Suricata's parser lose its place, so the alerts that follow it
are counted separately. These are synthetic captures; running the rules on the real
CICModbusDataset2023 captures is the next step.
