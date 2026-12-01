# Explainable Modbus/TCP intrusion detection

My final-year Cyber Security project at Lancaster University.

I take recorded industrial network traffic, work out which Modbus messages are being sent,
and look for three kinds of suspicious activity: **query flooding**, **suspicious write
operations** and **malformed Modbus messages**. Every alert says which rule fired, what it
saw, what it expected, and why that's suspicious, so an analyst can check it against the
packets.

The traffic and attack logs come from **CICModbusDataset2023** (Canadian Institute for
Cybersecurity). I didn't record them. What I built is the parser, the detection rules, the
alert explanations and the code that scores the alerts against the dataset's attack logs.

---

## Run the demo

On a Lancaster Linux VDI, from any folder:

```bash
cd ~/h-drive/modbus-ids-prototype
./demo.sh
```

It takes under a minute. It checks the machine, runs the tests, decodes a small capture,
runs every detector on it, prints the alerts, re-runs the Decision Tree experiment and shows
the saved E1/E2 results. Each part can also be run on its own:

| Command | What it does | Live or saved? |
|---|---|---|
| `./demo.sh check` | Checks Python, packages and files are in place | live |
| `./demo.sh tests` | Runs the automated tests | live |
| `./demo.sh parse` | Decodes `demo/data/demo_slice.pcap` into Modbus messages | live |
| `./demo.sh detect` | Runs L0, L1, L2, W0, W1 and LEN on those messages | live |
| `./demo.sh alerts` | Replays those alerts one by one, then the full evidence for the key ones | live |
| `./demo.sh suricata` | Generates the Suricata rules; runs them if Suricata is installed | live |
| `./demo.sh ml` | Re-runs the Decision Tree feasibility experiment | live |
| `./demo.sh results` | Shows the E1/E2 results from my original experiment | **saved** |
| `./demo.sh full` | Same as parse + detect, on the whole compromised-IED capture (2–3 min) | live |
| `./demo.sh saved` | Shows only saved outputs. Needs nothing but plain `python3` | **saved** |

"Live" means the output is produced at that moment, and the alert files have that time on
them. "Saved" means I'm showing a file from an earlier run, and the screen says so.

### First time on a machine

```bash
cd ~/h-drive/modbus-ids-prototype
./setup.sh            # once per project copy: installs packages from wheelhouse/, offline
./demo.sh prepare     # once: builds the demo capture and the evidence files
./demo.sh check       # should end with "ok  ready"
```

**Why there's no venv:** a venv in `~/modbus-env` sits on one VDI's local disk and is gone
when I get a different machine. Instead, `setup.sh` installs the exact package versions
listed in `requirements-lock.txt` into `vendor/`, inside the project on my H-drive, from
the wheel files in `wheelhouse/`. No internet is used. If a VDI can't use `vendor/`,
`demo.sh` notices and rebuilds it from `wheelhouse/` on that machine's local disk, still
offline. It needs Python 3.12, which is what the VDIs have.

On a fresh clone that has no `wheelhouse/`, run `./setup.sh --download` once with internet.

---

## The command-line tool

`demo.sh` just runs the tool in a sensible order. The tool itself is `./modbus-ids`:

```bash
./modbus-ids extract capture.pcap work/cap/cap      # PCAP -> Modbus messages
./modbus-ids detect work/cap/cap                    # all rules; saved as work/runs/<UTC time>_cap/
./modbus-ids watch                                  # full-screen console: replay the latest run (q quits)
./modbus-ids stream latest --delay 0.3              # alerts one at a time, oldest first, by severity colour
./modbus-ids show latest 4                          # full evidence for alert #4
./modbus-ids show latest --rule MB-LEN-001          # the first alert of a rule
./modbus-ids alerts work/runs/<run> --format table  # per-rule summary
./modbus-ids suricata-rules                         # the same calibration as a Suricata ruleset
./modbus-ids --help
```

This is how I'd work through alerts as an analyst: watch them come in (`watch` or `stream`),
then open the ones that matter (`show`).

**The console (`watch`).** A full-screen view that replays a saved run against the capture's
own clock. The header stays pinned: Modbus messages inspected, alerts by severity (red
critical, yellow medium, cyan info), uptime, the capture clock and a progress bar. Below it,
alerts are grouped by rule, window, source and destination, so a repeated alert bumps the
COUNT on one row (and PEAK keeps the highest value seen) instead of scrolling the screen away.
The newest individual alerts are listed at the bottom with the ID to open in `show`. Keys:
space pauses, `+`/`-` change speed, `q` quits and leaves a summary in the terminal.

It is a replay, not live capture: detection has already run on the recorded PCAP, and the
console reveals each message and alert at the time it happened in the capture. Idle gaps
longer than 2 s are skipped, and the header shows how much was skipped. It uses only the
standard library (the terminal's alternate screen, like `top`), so it needs nothing installed. Progress goes to stderr as timestamped log lines and results
go to stdout, so either can be saved or piped. Colour is only used in a terminal (and never
if `NO_COLOR` is set). The tool exits with 0 on success and 1 on an error.

**Every run is kept.** `detect` writes each run to its own folder, `work/runs/<UTC time>_<capture>/`:

- `fast.log`: one line per alert, in Suricata's fast.log layout:
  ```
  03/26/2023-10:05:00.000000  [**] [1:1000201:1] MB-WRITE-001 Unusual Modbus write (FC5) [**] [Classification: Unauthorized Command] [Priority: 1] {TCP} 185.175.0.2 -> 185.175.0.5
  ```
- `eve.json`: one JSON event per alert, in Suricata's EVE layout (`timestamp`, `src_ip`,
  `dest_ip`, `alert.signature_id`, `alert.severity` ...), plus my own evidence under
  `modbus_ids`: alert ID, observed and expected values, function codes, PCAP frame numbers and
  the explanation. A SIEM such as Splunk or Elastic can ingest it directly.
- `run.json`: what was run: input, config SHA-256, `rules.py` SHA-256, alerts per rule.
- the per-rule CSVs from `run.py detect`.

Every run's alerts are also appended to `work/logs/eve.json` and `work/logs/fast.log`, the
way a sensor keeps one long-running log. `work/runs/LATEST` points at the newest run.

Rule IDs, severities, classifications and ATT&CK for ICS techniques are in
`config/rule_metadata.json`. They label alerts; they don't change what is detected.

| Rule | ID | Severity | ATT&CK for ICS |
|---|---|---|---|
| L0 GEN-TCP-RATE | 1000001 | medium | T0814 Denial of Service |
| L1 GEN-DATA-RATE | 1000002 | medium | T0814 Denial of Service |
| L2 MB-FLOOD-001 | 1000101 | critical | T0814 Denial of Service |
| W0 MB-WRITE-000 | 1000200 | info | – (baseline: every write) |
| W1 MB-WRITE-001 | 1000201 | critical | T0855 Unauthorized Command Message; T0806 Brute Force I/O when it's a burst |
| LEN MB-LEN-001 | 1000301 | medium | – |

---

## Running the same rules in Suricata

`./modbus-ids suricata-rules` turns the frozen calibration into `suricata/modbus-ids.rules`,
so Suricata can apply the same detection on a live industrial network. The output is
Suricata's own `eve.json`, which `./modbus-ids stream` and `show` also read. Writes, write
bursts, floods and malformed messages carry over; the differences (Suricata counts in whole
seconds, and checks the first Modbus message in each TCP segment) and how I tested it are in
[`suricata/README.md`](suricata/README.md).

---

## How it works

```
PCAP  --extract.py-->  messages.csv + packets.csv  --rules.py-->  alerts (CSV, with explanations)
                                                                        |
                                    attack logs  --evaluate.py-->  metrics (per detector)
```

**`modbus_ids/extract.py`: the parser.** It reads the PCAP one packet at a time with
Scapy. For each direction of each TCP connection on port 502, it puts the bytes back in
order, so it can handle a message split across two packets, several messages stacked in one
packet, retransmissions and reused connections. It decodes the 7-byte MBAP header
(transaction ID, protocol ID, length, unit ID) itself, then the function code, address,
quantity and value. If the declared length doesn't match the bytes that are actually there,
the message is kept and flagged rather than thrown away. Output: one CSV row per Modbus
message and one per TCP packet.

**`modbus_ids/rules.py`: the detectors.**

| Rule | What it counts or checks | Reads Modbus? |
|---|---|---|
| L0 | All TCP packets to port 502 in a 0.1 s / 1 s window, including control packets | no |
| L1 | TCP packets to port 502 that carry data | no |
| L2 | Decoded Modbus requests (stacked requests count separately) | yes |
| W0 | Every write request (FC 5, 6, 15, 16): the no-context baseline | yes |
| W1 | Writes that are unusual: a (device, function, address) never written in normal traffic, an illegal FC5 value, or a burst of writes | yes |
| LEN | Messages whose length or protocol fields break the Modbus specification | yes |

`window_counts()` counts, for every event, how many events from the same source and
destination fall in the previous 0.1 s or 1 s. `detect_rate()` raises an alert when that
reaches the threshold.

**Thresholds** come from normal traffic only: the highest value seen in the benign capture
`normal-13` (10.74 hours), plus one. They're saved in `config/frozen_config.json` and never
changed after that, so the attack results can't have influenced them. Benign captures 14–17
were kept back for testing.

**`modbus_ids/evaluate.py`: scoring.** It groups the attack-log rows into attack
*episodes*. An episode only counts if the attacker's packets are actually in the capture.
It then scores each detector in two ways: how many episodes it caught, and how many
one-second intervals it flagged correctly or wrongly.

---

## Results (original experiment)

From my reproduction report (`evidence/original_experiment/REPORT.txt`, generated
24 Nov 2026). The full experiment was re-run and all 540 metric values (6 captures ×
9 detector settings × 10 metrics) matched the earlier run exactly. That shows the results
are reproducible. It doesn't prove the labels are perfect.

**E1: flooding (compromised-SCADA capture, 10 flood episodes)**

| Detector | Episodes caught |
|---|---|
| L0 (all TCP packets) | 0 / 10 |
| L1 (TCP data packets) | 10 / 10 |
| L2 (decoded Modbus requests) | 10 / 10 |

L0 missed everything because normal traffic in `normal-13` had bursts of TCP resets (457
packets in 0.1 s, 374 of them RST). That pushed its threshold to 458, far above the floods
(45–140 packets).

**E2: suspicious writes**

| Capture | W0 (every write) | W1 (context) |
|---|---|---|
| compromised-SCADA, episodes caught | 579 / 579 | 579 / 579 |
| compromised-SCADA, false-alarm 1 s intervals | 222 | 0 |
| external, episodes caught | 17 / 17 | 16 / 17 |

W1's one miss was a single FC5 write of 0 to coil 13: a target and value that also occur in
normal traffic, and only one write, so nothing looked unusual.

**LEN** matched 9 length-attack episodes in compromised-SCADA and 1 in external.

**Normal traffic (held-out benign captures, false-alarm incidents)**

| Detector | normal-14 | normal-15 | normal-16 | normal-17 |
|---|---|---|---|---|
| W0 (every write) | 190 | 504 | 225 | 386 |
| W1 (context) | 0 | 0 | 0 | 0 |
| L1 / L2 at 1 s | 5 / 5 | 0 / 0 | 0 / 0 | 0 / 0 |
| L0 at 0.1 s | 0 | 0 | 0 | 2 |
| LEN | 0 | 0 | 0 | 0 |

`normal-16` and `normal-17` were never looked at before the final run. `normal-14` was seen
during design (its false alarms are why I use a 0.1 s window), and `normal-15` was run once
at 1 s, so those two aren't fully independent.

Charts: `evidence/original_experiment/figures/` (copied from the reproduction run), for
example ![Flood episodes detected](evidence/original_experiment/figures/e1_flood_episodes_detected.png)

---

## Decision Tree experiment (provisional)

I also tried whether a small decision tree could learn a readable rule from per-window
counts (requests, reads, writes). **Its labels are provisional:** a window was labelled
suspicious if it had 3 or more requests, so the tree just re-learned that rule
(`request_count <= 2.5`). It shows the pipeline works. It is **not** a validated attack
detector. Proper labels would have to come from the attack logs, with training and testing
on different captures.

Results: [`ml_experiments/results/DECISION_TREE_RESULTS.md`](ml_experiments/results/DECISION_TREE_RESULTS.md).
Re-run with `./demo.sh ml`.

---

## Repository layout

```
run.py                     command line: extract | calibrate | detect | experiment
modbus_ids/                extract.py, rules.py, evaluate.py, experiment.py, show_results.py
config/                    frozen_config.json (thresholds), experiment.json, rule_metadata.json
tests/                     automated tests (python -m pytest)
modbus-ids                 the command-line tool (wraps run.py)
demo.sh, setup.sh          demo and offline setup
publish.sh                 publish to GitHub with the right layout and permissions
suricata/                  generated Suricata rules and how they were tested
scripts/                   CLI, exporters and demo helpers (standard library only)
requirements-lock.txt      exact package versions
demo/expected/             what a demo run should produce
evidence/                  saved outputs with their source and SHA-256
ml_experiments/            Decision Tree scripts and results
original_code/             my first prototype (parser, flood and write detectors, Decision Tree), as I wrote it
```

Not in git: the dataset, `work/` (runs and large intermediate files), `vendor/` and
`wheelhouse/`. To publish: `./publish.sh` (GitHub asks for a personal access token, not your
password).

## Reproducing the original experiment

This needs the 7 original PCAPs (benign `normal-13` to `normal-17`, compromised-SCADA
`veth291ab9a-0`, external `veth4edc015-0`) and the 4 attack logs, which aren't in this
repository. Extract each PCAP to `work/<name>` with `python run.py extract`, then run
`python run.py experiment config/experiment.json`. The recorded inputs are listed in
`evidence/original_experiment/`.

## Limitations

- Thresholds come from one benign capture; a different choice would give different
  thresholds.
- W1 checks the destination, function and address of a write, not who sent it.
- L0 counts TCP control packets on purpose, so bursts of resets in normal traffic set its
  threshold very high. That's a weakness of the baseline, not a bug.
- A message cut off at the very end of a capture file is marked incomplete, not counted as
  a length attack.
- The scoring leaves out uncertain intervals (around other attacks, or devices without a
  log). That's stated in the results, but it does affect the numbers.
- The Decision Tree labels are provisional (see above).

## Data and credit

CICModbusDataset2023, Canadian Institute for Cybersecurity, University of New Brunswick:
<https://www.unb.ca/cic/datasets/modbus-2023.html>. The captures and attack logs are theirs.
