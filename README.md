# Explainable Modbus/TCP IDS

This is my final year project 

Modbus/TCP has no authentication, so anyone on the network can send commands to a PLC.
My tool reads recorded Modbus traffic, decodes the messages and raises alerts for
flooding, suspicious writes and malformed messages. Each alert says which rule fired,
what value it saw and what the limit was, so you can go and check it in the packets.

The traffic and attack logs are from CICModbusDataset2023, I didn't record them myself.
The parser, rules, alerts and the scoring code are mine.


## What you need

- Linux with Python 3.12 (I used the uni VDIs, which have 3.12.3). It has to be 3.12,
  the package versions are pinned for it. If `python3` is a different version but you have
  3.12 installed somewhere, run things with `PYTHON=/path/to/python3.12` in front.
- The Python venv module, only for the first download. On Ubuntu that's
  `sudo apt install python3.12-venv` (the VDIs already have it).
- Internet once, for the packages (about 400 MB).
- For reproducing the experiment: the dataset, and about 2 GB of free disk space.


## Setup

    git clone https://github.com/techiebhoyaariz-wq/Explainable-Modbus-TCP-IDS.git
    cd Explainable-Modbus-TCP-IDS
    ./setup.sh --download

This downloads the exact package versions in `requirements-lock.txt` into `wheelhouse/`,
installs them into `vendor/` inside the project and runs the tests. It should end with
`15 passed`. After this nothing needs the internet.

I didn't use a venv because on the VDIs you get a different machine each login and the
venv doesn't carry over. `vendor/` is inside the project folder so it does. If the H-drive
is nearly full it installs into `~/.cache/modbus-ids/` instead.

If the packages ever get broken, `./setup.sh --force` deletes them and installs again.


## Getting the dataset

Reproducing the experiment and preparing the demo both need the dataset. Without it only
`./demo.sh saved` works (see Demo).

1. Download CICModbusDataset2023 from https://www.unb.ca/cic/datasets/modbus-2023.html and
   unzip it anywhere. If there are more zip files inside, unzip those as well.

2. Tell the terminal where it is. You want the folder that has `benign` and `attack`
   inside it, it's normally called `Modbus Dataset`:

       DATASET="/path/to/Modbus Dataset"

   (change the path to yours and keep the quotes, the folder name has a space in it)

3. Check it's the right folder before running anything:

       ls "$DATASET/benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap"

   If that prints the file name you're good. If it says "No such file or directory" the
   path is wrong or the unzip didn't finish. This finds where the file really is:

       find ~ -name "veth5bbeaa2-normal-13.pcap" 2>/dev/null

   `DATASET` is everything in that result before `/benign/`.

The commands below use `$DATASET`. It's forgotten when you close the terminal, so set it
again (step 2) in a new one.


## Reproducing the whole experiment

    ./reproduce.sh "$DATASET"

The script then does everything itself:

- Checks the 7 captures and 4 attack logs I used are there and are the exact same files
  (sha256). The captures are normal-13 to normal-17 from `benign/scada-hmi`, the
  compromised SCADA capture `veth291ab9a-0.pcap` and the external capture
  `veth4edc015-0.pcap`. If a file is missing or different it tells you which one and stops.
- Checks `config/frozen_config.json` (the thresholds) hasn't been changed.
- Decodes all 7 captures. This takes a few minutes each, so about 20-30 minutes in
  total. The decoded files go in `~/.cache/modbus-ids/reproduce/` and get reused if you
  run it again, so a second run is quick.
- Runs every detector on every capture with the frozen thresholds and scores them against
  the attack logs.
- Compares every number with my saved results in `evidence/original_experiment/metrics.csv`
  and prints the E1/E2 results.

At the end you should see:

    1026 of 1026 values match the saved results (54 rows: captures x detector settings)
      ok  reproduced, the numbers are the same as my original run

The new results are saved in `work/reproduce/` (`metrics.csv`, `run_metadata.json`, the log
and `COMPARISON.txt`). If anything is different, `COMPARISON.txt` lists the capture,
detector, column, new value and my value.

### If it stops early

Anything that says `error` stops the script there. The experiment doesn't carry on and you
don't get results until it's fixed. Fix it, then run the same command again:

    ./reproduce.sh "$DATASET"

It picks up where it stopped, captures that are already decoded aren't decoded again.

**`can't find the dataset`**

The folder you gave doesn't exist. Set `DATASET` again and check it (steps 2 and 3 of
"Getting the dataset"). A typo or missing quotes are the usual reasons.

**`missing: benign/scada-hmi/...`** (or any other path)

The folder exists but that file isn't inside it.

- Every file listed as missing: it's the wrong folder, or the dataset wasn't fully
  unzipped. Find where the files really are:

      find ~ -name "veth5bbeaa2-normal-13.pcap" 2>/dev/null

  Set `DATASET` to everything in the result before `/benign/`. If it finds nothing, the
  captures aren't on the machine, unzip or download the dataset again.
- Only one or two missing: the unzip was cut short (often a full disk, check with `df -h`).
  Unzip the dataset again.

**`different file: ...`**

The file is there but it isn't byte for byte the one I used, normally a broken download or
unzip. Delete that file, unzip it from the dataset zip again and re-run. If it still says
different, download the dataset again.

**`config/frozen_config.json has been changed`**

The thresholds file was edited. Put my version back:

    git checkout config/frozen_config.json

**`need Python 3.12`**

The script couldn't find Python 3.12. See if it's installed:

    python3.12 --version

If that prints a version, run it like this:

    PYTHON="$(command -v python3.12)" ./reproduce.sh "$DATASET"

If it says command not found, install it first (Ubuntu: `sudo apt install python3.12 python3.12-venv`).

**`packages aren't installed and there's no wheelhouse/ folder`** or **`couldn't install the packages`**

Setup wasn't run or didn't finish. Run it and wait for `15 passed`:

    ./setup.sh --download

**`decoding <name> failed, see <file>.log`**

One capture couldn't be decoded. The error shows the log file, the reason is at the bottom:

    tail -20 ~/.cache/modbus-ids/reproduce/work/<name>.log

- "No space left on device": free up space (it needs about 2 GB) and re-run.
- "Killed" or "MemoryError": the machine ran out of memory. Close other programs and re-run.
- Anything else: please send me that log.

**`experiment failed, see .../experiment.log`**

Decoding worked but the detector run crashed. Same thing:

    tail -20 ~/.cache/modbus-ids/reproduce/experiment.log

If it's not disk space or memory, send me the log.

**`warning  some values are different`** (right at the end)

This one isn't a crash. The experiment ran all the way through but some of your numbers
aren't the same as mine. They're listed in `work/reproduce/COMPARISON.txt`. It shouldn't
happen when all 11 files passed the check in step 1, so send me that file if it does.


## Demo

The demo uses a short cut of the compromised IED capture so it runs in about a minute.
The cut isn't in the repo, it has to be made from the dataset once first:

    FULL_PCAP="$DATASET/attack/compromised-ied/trust-scada-hmi/trust-scada-network-captures/veth3efd353-10.pcap" ./demo.sh prepare
    ./demo.sh

The first line is one long command, copy all of it. It takes 2-3 minutes and only has to
be done once.

Without the dataset `./demo.sh saved` still shows my saved alerts and results.

`./demo.sh watch` opens the alert console. It replays the alerts in time with the capture,
so it's a replay and not live. Space pauses, + and - change speed, q quits.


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


## Using it on another capture

    ./modbus-ids extract capture.pcap work/cap/cap
    ./modbus-ids detect work/cap/cap
    ./modbus-ids watch

Each `detect` run goes in its own folder in `work/runs/`, with the alerts as CSV files, a
`fast.log` and `eve.json` in Suricata's format, and `run.json` saying which input and config
were used.


## All the commands

    ./setup.sh --download         first time: download the packages, install, run the tests
    ./setup.sh                    install again from wheelhouse/ (no internet)
    ./setup.sh --force            delete the installed packages and install again
    ./reproduce.sh "<dataset>"    re-run the whole experiment and compare with my results

    ./demo.sh                     the full demo, all the steps below in order
    ./demo.sh check               is everything installed
    ./demo.sh tests               run the tests
    ./demo.sh parse               decode the demo capture
    ./demo.sh detect              run all the rules on it
    ./demo.sh alerts              replay the alerts in the console, then show a few in full
    ./demo.sh suricata            write the Suricata rules (runs them too if Suricata is installed)
    ./demo.sh ml                  re-run the decision tree
    ./demo.sh results             my saved E1/E2 results
    ./demo.sh watch               just the alerts console
    ./demo.sh saved               saved outputs only, no dataset needed
    ./demo.sh prepare             once: cut the demo capture out of the dataset
    ./demo.sh help                this list

    ./modbus-ids extract <pcap> <out>    decode a PCAP
    ./modbus-ids detect <out>            run all the rules, saves a run in work/runs/
    ./modbus-ids alerts [latest]         how many alerts each rule raised
    ./modbus-ids stream                  list the alerts one by one
    ./modbus-ids watch                   alerts console (space pause, +/- speed, q quit)
    ./modbus-ids show latest 4           full evidence for alert 4
    ./modbus-ids suricata-rules          write the thresholds out as Suricata rules
    ./modbus-ids test                    run the tests

    ./publish.sh                  how I put this on GitHub (you won't need it)

`./suricata/README.md` explains the Suricata rules.


## Limitations

- Thresholds come from one normal capture only.
- W1 looks at where a write goes, not who sent it.
- The scoring skips intervals near other attacks, which changes the numbers a bit.
- The decision tree labels are made up (see above).


## Dataset

CICModbusDataset2023, Canadian Institute for Cybersecurity, UNB:
https://www.unb.ca/cic/datasets/modbus-2023.html
