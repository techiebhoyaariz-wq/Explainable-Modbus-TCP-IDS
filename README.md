# Explainable Modbus/TCP IDS

This is my final year project (BSc Cyber Security, Lancaster University).

Modbus/TCP has no authentication, so anyone on the network can send commands to a PLC.
My tool reads recorded Modbus traffic, decodes the messages and raises alerts for
flooding, suspicious writes and malformed messages. Each alert says which rule fired,
what value it saw and what the limit was, so you can go and check it in the packets.

The traffic and attack logs are from CICModbusDataset2023, I didn't record them myself.
The parser, rules, alerts and the scoring code are mine.


## Setup

You need Linux and Python 3.12 (I used the uni VDIs which have 3.12.3).

    git clone https://github.com/techiebhoyaariz-wq/Explainable-Modbus-TCP-IDS.git
    cd Explainable-Modbus-TCP-IDS
    ./setup.sh --download

The first time needs internet to download the packages. It installs them into `vendor/`
inside the project and runs the tests, you should get `15 passed`.

I didn't use a venv because on the VDIs you get a different machine each login and the
venv doesn't carry over. `vendor/` is inside the project folder so it does.


## Reproducing my results

Download the dataset from https://www.unb.ca/cic/datasets/modbus-2023.html and unzip it.
Then run:

    ./reproduce.sh "/path/to/Modbus Dataset"

It checks the 7 captures and 4 attack logs are the same files I used (sha256), checks the
thresholds file hasn't been changed, decodes everything, runs all the detectors and
compares the numbers with my saved ones in `evidence/original_experiment/metrics.csv`.

Decoding takes a few minutes per capture. At the end you should see:

    1026 of 1026 values match the saved results

If something is different it prints what and saves it in `work/reproduce/COMPARISON.txt`.


## Demo

The demo uses a short cut of the compromised IED capture so it runs in about a minute.
The cut has to be made from the dataset first:

    FULL_PCAP="/path/to/Modbus Dataset/attack/compromised-ied/trust-scada-hmi/trust-scada-network-captures/veth3efd353-10.pcap" ./demo.sh prepare
    ./demo.sh

`./demo.sh help` shows the separate steps. `./demo.sh watch` opens the alert console,
which replays the alerts in time with the capture (it's a replay, not live). Space pauses,
+ and - change speed, q quits.


## How it works

- `modbus_ids/extract.py` reads the PCAP with Scapy, puts each TCP stream on port 502 back
  in order and decodes the MBAP header and the request. If the length field is wrong the
  message is kept and flagged, not dropped.
- `modbus_ids/rules.py` has the detectors.
- `modbus_ids/evaluate.py` scores the alerts against the attack logs.

The detectors:

- L0 counts all TCP packets to port 502, L1 only ones with data, L2 counts decoded Modbus
  requests. Windows of 0.1 s and 1 s.
- W0 alerts on every write. W1 only alerts on writes that never happen in normal traffic,
  illegal FC5 values, or bursts of writes.
- LEN alerts on messages that break the length rules in the Modbus spec.

L0, L1 and W0 don't need the parser, they're the baselines I compare against.

The thresholds are the highest value in the normal capture normal-13 plus one. I saved them
in `config/frozen_config.json` before running anything on attack traffic and didn't change
them after.


## Results

Flooding (compromised SCADA, 10 flood episodes): L0 caught 0, L1 caught 10, L2 caught 10.
L0 missed them because normal-13 had bursts of TCP resets which pushed its threshold up to
458, and the floods were only 45 to 140 packets.

Writes: in compromised SCADA both W0 and W1 caught all 579 episodes, but W0 had 222 false
alarm seconds and W1 had none. In the external capture W0 caught 17/17 and W1 16/17. The
one W1 missed was a single normal looking write (FC5, coil 13, value 0).

LEN caught 9 length attacks in compromised SCADA and 1 in external.

False alarms on normal-14, 15, 16 and 17:
W0 had 190, 504, 225 and 386. W1 had none. L1 and L2 at 1 s had 5 on normal-14 only.
L0 at 0.1 s had 2 on normal-17 only. LEN had none.

I'd already looked at normal-14 and 15 while building it, so 16 and 17 are the only
completely unseen ones.

Graphs are in `evidence/original_experiment/figures/`.


## Decision tree (not finished)

I tried a decision tree on request, read and write counts. The labels were just "3 or more
requests in the window" so the tree only learned that rule back. It shows the pipeline
works but it's not a real detector yet, it would need labels from the attack logs.
`./demo.sh ml` runs it.


## Other captures

    ./modbus-ids extract capture.pcap work/cap/cap
    ./modbus-ids detect work/cap/cap
    ./modbus-ids watch
    ./modbus-ids show latest 4

Each run goes in `work/runs/`, with a `fast.log` and `eve.json` in Suricata's format.
`./modbus-ids suricata-rules` writes the thresholds out as Suricata rules, see
`suricata/README.md`.


## Limitations

- Thresholds come from one normal capture only.
- W1 looks at where a write goes, not who sent it.
- The scoring skips intervals near other attacks, which changes the numbers a bit.
- The decision tree labels aren't real (see above).


## Dataset

CICModbusDataset2023, Canadian Institute for Cybersecurity, UNB:
https://www.unb.ca/cic/datasets/modbus-2023.html
