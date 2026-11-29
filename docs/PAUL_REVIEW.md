# 25-minute code review walkthrough

One terminal, opened in the project folder. Every command below works from the project
root, and `demo.sh` also works from any other folder. Lines starting with **Say:** are
what I want to get across, in my own words.

```bash
cd ~/h-drive/modbus-ids-prototype
```

To open a file at the right place, use `less` (scroll with the arrow keys, `q` to quit):
`less -N +/'def window_counts' modbus_ids/rules.py`

---

## Before the meeting (the day before, and again 10 minutes before)

```bash
cd ~/h-drive/modbus-ids-prototype
./demo.sh check          # must end with "ok  ready"
./demo.sh                # full run once, so nothing is a surprise
```

If `check` doesn't end with `ok  ready`, run `./setup.sh` (offline, about 1 minute) and then
`./demo.sh check` again. Rehearse on whatever VDI you get on the day, not the one you
prepared on.

Keep `cat demo/expected/alert_counts.json` in mind: those are the counts the live run
should produce.

---

## 0:00–2:00 What the project is (no terminal)

**Say:** "I take recorded Modbus/TCP traffic from CICModbusDataset2023, decode the Modbus
messages myself, and run explainable rules for three things: query flooding, suspicious
writes and malformed messages. The PCAPs and attack logs are the dataset authors'. The
parser, rules, alert explanations and evaluation are mine. The two research questions are:
does decoding Modbus beat generic packet counting for floods (E1), and does adding normal
context to write alerts cut false alarms (E2)?"

## 2:00–4:00 The machine is ready

```bash
./demo.sh check
```
Expected: `ok` lines for Python 3.12, the packages, the source files, the frozen config
(`sha256=ec19d423 (verified)`), the demo capture and the saved evidence, then `ok  ready`.

**Say:** "The packages live in `vendor/` on my H-drive, installed offline from pinned wheel
files, so it doesn't matter which VDI I get. That's what went wrong last time."

## 4:00–6:00 Tests

```bash
./demo.sh tests
```
Expected: `N passed` (no failures).
Files: `tests/test_extract.py`, `tests/test_rules_and_eval.py`.

**Say:** "These are known-answer tests. I build a small capture where I know the answer,
including stacked messages, a message split over two packets, a retransmission, a fake
length field and a reused connection, and check the parser and rules give exactly that."

## 6:00–11:00 The parser

Open it:
```bash
grep -n "^def \|^class \|    def " modbus_ids/extract.py
less -N +/'def drain' modbus_ids/extract.py
```
Points to show:
- `class Direction`: one byte buffer per direction of each TCP connection.
- the sequence-number block (`diff = (seq - ds.next_seq)`): old bytes from retransmissions
  are skipped, and a gap means bytes are missing.
- `drain()`: reads the 7-byte MBAP header, uses the declared length to find where the
  message ends, and keeps going if several messages are stacked in one packet. If the length
  is impossible, or claims more bytes than arrive, the message is **kept and flagged**, not
  dropped.

Run it:
```bash
./demo.sh parse
```
Expected: `INFO extract` log lines with the counts (packets, Modbus packets, messages,
requests, responses, incomplete messages, retransmissions, sequence gaps) and the files
written, then a small table of example messages: a read, a write, a stacked one (the second
Modbus message inside the same TCP packet) and a flagged one (`mbap_len_exceeds_data` or
`pdu_len_mismatch`).

**Say:** "Nothing is silently dropped: anything I can't decode cleanly is kept with a flag.
`sequence_gaps` counts places where bytes are missing from a TCP stream; the parser
flushes and flags around a gap instead of guessing. This demo file is cut out of a bigger
capture, so a gap can appear where two pieces meet; on the full captures it was 0."

## 11:00–16:00 The rules and thresholds

```bash
grep -n "^def " modbus_ids/rules.py
less -N +/'def window_counts' modbus_ids/rules.py
cat config/frozen_config.json | head -40
```
Points to show:
- `window_counts()`: for each event, how many events from the same source and destination
  fall in the previous 0.1 s (or 1 s). It's one line using `searchsorted`.
- `feature_series()`: L0, L1 and L2 use the **same** counting and differ only in what they
  count: all TCP packets, TCP data packets, or decoded Modbus requests.
- `calibrate()`: threshold = highest value in benign `normal-13` + 1. W1 also records which
  (device, function, address) writes happen normally.
- `detect_w1()`: the three reasons a write is unusual.
- `detect_len()`: fires on the parser's length and protocol flags.

Run it:
```bash
./demo.sh detect
```
Expected: timestamped `INFO` log lines (config fingerprint, number of messages, where the
alerts were written), then a table: rule name, detector, severity, number of alerts, first
seen, ATT&CK technique. Last line: `ok  same alert counts as the prepared run`.

**Say:** "The thresholds came from normal traffic only and were frozen before I looked at
any attack results, so I couldn't tune them to the answers. Benign 14 to 17 were kept back
for testing. Picking file 13 is a choice, not the one right answer, and I list it as a
limitation."

## 16:00–19:00 The alerts, as an analyst would see them

```bash
./demo.sh alerts
./modbus-ids show latest 1
ls work/runs/
cat "$(cat work/runs/LATEST)/run.json"
```
Expected: the alerts arrive one at a time, oldest first, each with an ID, time, severity
(red high, yellow medium, cyan low), rule, flow, and observed vs expected. Then the full
evidence for the first unusual write, flood and malformed message. `ls work/runs/` shows that
every run is kept in its own folder.

**Say:** "In detection engineering you don't read every alert at once. They come in as a
stream, you sort by severity, and you open the ones that matter. Each alert says what it saw,
what normal looks like and why it fired, with the PCAP frame numbers, so I can find the
packet in Wireshark with `frame.number == N`. Every run is saved in its own folder with
`fast.log` and `eve.json` in Suricata's formats, and a `run.json` recording the config and
code fingerprints. Every run's alerts are also appended to one long-running log, like a
sensor feeding a SIEM."

If asked about the ATT&CK column: "Floods map to T0814 Denial of Service, unusual writes to
T0855 Unauthorized Command Message, and write bursts also to T0806 Brute Force I/O. That's in
`config/rule_metadata.json`; it labels alerts and doesn't change detection."

**If asked "could this run on a real network?"**
```bash
./demo.sh suricata
less suricata/modbus-ids.rules
```
**Say:** "My Python tool works offline on captures. For a live network I generate a Suricata
ruleset from the same frozen calibration: the same allow-list of normal writes, the same
flood and burst thresholds. Suricata writes the same `eve.json` format, and my tool can
stream and show Suricata's alerts too. Two things I only found by testing: Suricata numbers
Modbus addresses from 1, and a `pass` rule switches off inspection for the whole connection,
so the allow-list had to be explicit address checks. Suricata counts in whole seconds, so the
0.1 s windows become 1 s. That's all written up in `suricata/README.md`."

## 19:00–22:00 Evaluation and results

```bash
less -N +/'def episodes' modbus_ids/evaluate.py
./demo.sh results
```
Points to show:
- `episodes()`: attack-log rows grouped into attacks.
- `mark_observed()`: an attack only counts if the attacker's packets are actually in the
  capture; logged-but-not-sent attacks are reported separately, not counted as misses.
- one-second intervals: TP, FP, FN, TN, plus an uncertain bucket that is excluded.

Expected: the saved tables for compromised-SCADA and external, labelled **SAVED**.

**Say:** "This is the original experiment, not re-run now, because it needs the seven
original PCAPs. I did re-run it on 24 November: all 540 metric values matched exactly. For
floods, L0 caught 0 of 10, but L1 and L2 caught 10 of 10. L0 failed because normal traffic
had bursts of TCP resets that pushed its threshold to 458. For writes, W0 and W1 both caught
579 of 579 brute-force episodes, but W0 flagged 222 normal one-second intervals and W1 none.
W1 missed one external write: a single legal write to a coil that's also written normally."

## 22:00–24:00 Decision Tree

```bash
./demo.sh ml
```
Expected: `Total windows`, the suspicious/normal window counts, and the learned rule
`request_count <= 2.50 -> class 0`, then a check that `ml_features.csv` was regenerated
identically.
Saved copy: `ml_experiments/results/DECISION_TREE_RESULTS.md`.

**Say:** "This was a feasibility test, and I want to be upfront about it. The labels came
from a rule, 3 or more requests in a window, so the tree just learned that rule back. It
shows the feature pipeline works. It isn't an attack detector, and I'm not claiming accuracy
from it. Doing it properly needs labels from the attack logs and separate training and test
captures; `evaluate_decision_tree.py` is set up for that."

## 24:00–25:00 Limitations, then questions

- one calibration capture
- W1 doesn't know who sent a write
- scoring excludes uncertain intervals
- Decision Tree labels are provisional

---

## If something goes wrong

| What you see | Do this |
|---|---|
| `No Python 3.12 found` | `./demo.sh saved` (shows everything saved, needs plain python3) |
| `Packages not found ... rebuilding them offline` | wait about 1 minute, it fixes itself |
| `No demo PCAP` | `./demo.sh prepare` (2–3 min), or `./demo.sh saved` |
| `warning  alert counts differ` after detect | the alerts were still generated; show them with `./demo.sh alerts` and say the counts differ from the prepared run |
| anything else | `./demo.sh saved`, then explain from the code |

## Likely questions

**Does the reassembly handle incomplete or stacked messages?** Yes. Stacked messages are
decoded in a loop in `drain()`. A split message waits in the buffer for the next segment. If
the declared length is bigger than what arrives and the next segment looks like a new
header, it's flagged `mbap_len_exceeds_data`. Leftover bytes at a connection close or the
end of the file are flushed and flagged, never dropped. The tests cover each case.

**Is the sliding window right?** `window_counts` counts events in `(t - w, t]` for every
event. It's checked in `test_calibration_thresholds`: 4 polling requests within 0.06 s give
a maximum of 4 and a threshold of 5.

**Is the calibration split fair?** Thresholds came only from benign 13 and were frozen
first. Benign 16 and 17 were never looked at before the final run. Benign 15 was run once
during an earlier audit, and benign 14's false alarms are what made me choose the 0.1 s
window, so I report those two separately. One calibration capture is a limitation.

**Is matching alerts to logs fair?** Both detectors in each comparison get exactly the same
scoring. An attack only counts if it's visible on the wire, and uncertain intervals are
excluded and reported.

**Why not just use Zeek or Suricata?** Both can already read Modbus, and I'm not claiming my
tool beats them; I haven't benchmarked against them. My contribution is the rule design
(Modbus-aware counting, writes judged against normal behaviour), the explanation on every
alert, and a like-for-like evaluation of each rule against a simpler baseline on public
labelled data.

**Did you change anything after seeing results?** The thresholds, never: the frozen config
still has the same SHA-256 (`ec19d423…`). Two fixes to how the *labels* were scored were made
after the first full run, and they're documented in my verification log: positives are only
counted in the attacker-to-target direction, and a single-packet attack (like a length
attack) counts as observed if one packet is on the wire. Without the first fix, LEN showed
recall 0.5 despite catching 9 of 9 episodes.
