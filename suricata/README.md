# Suricata rules

My IDS works on recorded captures. To use the same detection on a live network I wrote
the thresholds out as Suricata rules. `modbus-ids.rules` is made by
`./modbus-ids suricata-rules` from `config/frozen_config.json`, so it uses the same
thresholds and the same list of normal writes as my Python code.
`modbus-ids-baseline.rules` is the W0 rule (every write) for comparison.

To run them on a capture:

```
mkdir out
TZ=UTC suricata -r capture.pcap -S suricata/modbus-ids.rules -l out -k none \
    --set app-layer.protocols.modbus.enabled=yes --set stream.reassembly.depth=0
./modbus-ids watch out/eve.json
```

Suricata's Modbus parser is off by default, so it has to be turned on. The reassembly depth
is set to 0 because the Modbus connections stay open for hours and Suricata would otherwise
stop looking at them after the first megabyte.

It isn't an exact copy of my rules. Suricata counts in whole seconds, so my 0.1 s windows
become 1 s. Its byte checks only look at the first Modbus message in each TCP packet, where
my parser checks every message. The flood rule only counts read requests, because
Suricata's modbus keyword can't count reads and writes together (the floods in the dataset
are reads). For malformed messages it uses Suricata's own parser instead of mine.

Two things I only found out by testing: Suricata's modbus keyword counts addresses from 1,
not 0, and a `pass` rule on Modbus stops Suricata checking the rest of that connection, so
the normal writes are allowed with byte checks instead.

I tested the rules with Suricata 7.0.3 on two small Modbus captures I made: a normal one,
and the same traffic with attacks added (FC5 writes with an illegal value to an unused coil,
a request flood and a message with a wrong length). With the rules calibrated on the normal
capture, the normal capture gave 0 alerts. The attack capture gave 5 unusual writes, 5
illegal FC5 values, 1 write burst, 3 flood alerts and 16 malformed message alerts. The W0
baseline gave 20 alerts on the normal capture and 15 on the attack one. These were made up
captures; I haven't run the rules on the full dataset yet.
