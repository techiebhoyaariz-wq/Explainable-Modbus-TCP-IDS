The system analyses recorded Modbus/TCP traffic on TCP port 502 from CICModbusDataset2023. It decodes network traffic, checks for flooding, suspicious write operations and malformed Modbus messages, generates understandable alerts, and compares detections with labelled attack logs

The Work I had Created: is the custom parser, detection rules, alert explanations and evaluation code. The PCAP files and attack logs were recorded by the dataset researchers. The idea is to take recorded network traffic, work out what Modbus messages are being sent, and then look for unusual activity. I'm mainly looking at query flooding, suspicious write operations and malformed Modbus messages.
I used CICModbusDataset2023 for the network captures and attack logs. I didn't generate those PCAPs myself. What I've built is the parser, the detection rules and the code that evaluates the results.

What Each File does:

- **extract.py** : reads  the PCAP files and “extracts the Modbus TCP DATA”
- 
- **rules.py:**</u>  this runs ALL the experiments, so  L0, L1, L2… and W0, W1 and finally LEN
- 
- **evaluate.py**:</u> this is what **Matched the ALERTS** to **attack labels**, **then METRICS are calculated like TP, FN FP, Recall etc**
- 
- **experiment.py**:</u>  this executes “configured experiment”
- 
- **run.py:**   this is the **MAIN COMMAND LINE INTERFACE!**
- 
- **frozen_config.json**:is where the FIXED Threshold, calibrated from BENIGN traffic stores (NOTE: why did we use benign to calibrate it)
- 
- **reproduce_and_verify.py:** this is what **RUNS the Original Experimental Results**
- 
- **finalize_outputs.py**:  this is what **shows the “supporting evidence”**




NOTE: run.py is just the command-line entry point... experiment.py just runs the full experiment

The Detection Rules:
L0	All TCP packets sent to port 502, including TCP control packets. No Modbus decoding.
L1	TCP packets with data sent to port 502. Still no Modbus decoding.
L2	Actual decoded Modbus requests. A TCP packet can contain more than one request.
W0	Every Modbus write request. This is the simple baseline.
W1	Writes that look unusual: a previously unseen write target, an illegal value where checked, or too many writes in a short period.
LEN	Malformed Modbus messages, including inconsistent declared lengths.


For flooding, window_counts() counts how many events fall inside a moving 0.1-second or 1-second window. detect_rate() compares those counts with the saved threshold and decides whether to raise an alert.

MBAP validation means checking the Modbus TCP header: transaction ID, protocol ID, declared length and unit ID, and whether the message structure is consistent with what was received. The parser also has to deal with messages split between TCP segments and multiple messages stacked together.

Why I used benign13: I needed an example of normal traffic to work out the thresholds. I used the dataset's benign13 capture for that, then kept benign14 to benign17 for testing normal traffic that hadn't been used to set those thresholds.


Frozen configuration (config/frozen_config.json) just means I saved those thresholds and didn't change them after seeing the attack results, so didn't need to keep changing them!

Walkthrough

cd ~/h-drive/modbus-ids-prototype
ls

My project takes recorded Modbus TCP network traffic, decodes the messages, checks for flooding and suspicious writes, and gives an explanation when it raises an alert. The alerts are then compared with traffic logs.

- modbus_ids/extract.py – parsing the traffic.
- modbus_ids/rules.py – detection rules.
- modbus_ids/evaluate.py – checking alerts against attack logs.
- modbus_ids/experiment.py – running the configured evaluation.
- config/frozen_config.json – unchanged calibration settings.
- run.py – the command used to start each stage.


The PARSER Running

Open modbus_ids/extract.py. Explain how it reads the PCAP, follows TCP byte streams, checks the MBAP header and writes structured messages.

For this example is a compromised IED packet capture:  

~/modbus-env/bin/python run.py extract "$HOME/h-drive/Modbus Dataset/attack/compromised-ied/trust-scada-hmi/trust-scada-network-captures/veth3efd353-10.pcap" work/paul_demo


Showing the Extraction Summary

cat work/paul_demo_summary.txt   - this will create 3 packets so

work/paul_demo_packets.csv – information about TCP packets.
work/paul_demo_messages.csv – decoded Modbus requests and responses.
work/paul_demo_summary.txt – processing counts

src and dst are the communicating IP addresses; direction tells us request or response.
func_code says what the device is doing; address and value show which coil/register is involved and the value where applicable
mbap_len is the length declared in the Modbus header and flags records parsing problems

The Detection Code:
- modbus_ids/rules.py.

rules.py

This command will point to the functions I implemented  

window_counts(), detect_rate(), detect_w0(), detect_w1() and detect_len()

L0, L1 and L2 all count events over the same period. The difference is what they're counting. L0 counts all TCP packets to the Modbus port, L1 only TCP packets with data, and L2 the actual decoded Modbus requests.

Window_Counts():  L0, L1 and L2 all count events over the same period. The difference is what they're counting. L0 counts all TCP packets to the Modbus port, L1 only TCP packets with data, and L2 the actual decoded Modbus requests.

The SAVED Thresholds
- cat config/frozen_config.json


Run the IDS and show a real alert (Using already decoded capture for now)

~/modbus-env/bin/python run.py detect work/paul_demo --config config/frozen_config.json --outdir work/paul_alerts


ls work/paul_alerts


~/modbus-env/bin/python -c 'import pandas as pd; from pathlib import Path; p=Path("work/paul_alerts"); files=sorted(p.glob("*LEN*raw.csv"))+sorted(p.glob("*W0*raw.csv")); [(print("\n", f.name), print(pd.read_csv(f)[["rule_id","src","dst","observed","explanation"]].head(2).to_string(index=False))) for f in files]'


The alert says which rule triggered, which devices were involved, what the IDS observed and why it considered that activity suspicious. It also keeps timestamps and packet-frame references, so an analyst can trace the evidence


Finally the ML Experiment
- It is something I tried to see whether a simple machine-learning model could learn a readable rule from traffic features.

ml_experiments/decision_tree_experiment.py – groups traffic into 0.1-second windows and counts requests, reads and writes.


ml_experiments/test_run/ml_features.csv – those counts for each time window.

~/h-drive/Modbus-IDS/original_code/train_decision_tree.py – the separate training script. Copy this into the GitHub ml_experiments/ folder if you want it available in the repository; do not claim it lives there already.

Running the Training Features: is this
- (cd ml_experiments/test_run && ~/modbus-env/bin/python "$HOME/h-drive/Modbus-IDS/original_code/train_decision_tree.py")


Evaluating the Rules
- modbus_ids/evaluate.py and modbus_ids/experiment.py



I compare the IDS alerts with the dataset's attack logs. I look at two things: whether a whole logged attack episode was detected, and which one-second evaluation intervals were correctly or incorrectly flagged
NOTE: attack episode is one attack occurrence, grouped from its log entries. A one second evaluation interval is a one-second slice used to score alerts against the recorded attack activity.




Questions to Check

Does the TCP reassembly and MBAP parsing make sense, particularly for incomplete or stacked messages?
Are the sliding window rate rules and W1 context checks implemented correctly?
Is the benign13 calibration,  benign14–17 testing split reasonable, and are the attack-log matching rules fair?
Are there any issues serious enough to change the dissertation's conclusions?



The More Comprehensive Command
- ~/modbus-env/bin/python scripts/reproduce_and_verify.py --dataset "/path/to/Modbus Dataset"

































