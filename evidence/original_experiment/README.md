# My saved results

These are the results of my experiment. I copied them here on 29 Nov 2026 from my
verification run on the VDI (`~/h-drive/modbus-ids-reproduction`), so they can be checked
without the dataset. Nothing in them was edited.

- `metrics.csv` has every number: one row per capture and detector.
- `REPORT.txt` is the report from the verification run. It re-ran the whole experiment and
  compared it with the earlier run (all 540 values it checked matched).
- `run_metadata.json` records the Python and package versions and the config hash.
- `alert_samples/` has the first 20 alerts of some detectors, so you can see what an alert
  looks like.
- `figures/` has the charts.

`./reproduce.sh` re-runs everything from the dataset and compares the new `metrics.csv` with
this one.


## Input files

All from CICModbusDataset2023, paths inside the `Modbus Dataset` folder.

Normal traffic, captured at the SCADA HMI. normal-13 was only used to set the thresholds.

    64d569e47bd9a4e0d03d34a426b57b2e3d07698daf7594f6499fafb0bcc22c18  benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap
    0792a25357f036e2d5349e0ff69b1b722cb8e99b2678bb0c7709aef586f9b161  benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap
    5968d38c5cc52c7e469d94abae41a542ed6f19065c5b845e2b4cc4e80f4d0333  benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap
    eb72855d4244ae04604cff1acc6165091d5196b458d3f7f74331631810a538b0  benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap
    4dcb9e8dcad706afe6a00f9523a311c96a2f5c94d1e880cfc55d9f2dace9db69  benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-17.pcap

Compromised SCADA attack (captured at the SCADA HMI, 8.35 hours, attacker 185.175.0.3):

    a17daaa93177e0287282dcf5898a2ba2352b381608136d0ff61a32087c260ce3  attack/compromised-scada/scada-hmi/scada-hmi-network-capture/veth291ab9a-0.pcap

External attacker (captured at IED1A 185.175.0.4, 10.22 hours, attacker 185.175.0.7). I use
the IED1A capture here because this attacker talks straight to the device, so the SCADA
HMI capture can't see it.

    919e99ca82b07a19f5c6ff4339a99aedf6fc04cebe98bdb9b11388651b0b27b5  attack/external/ied1a/ied1a-network-capture/veth4edc015-0.pcap

Attack logs:

    0703d796f3e9623d1368cef9b60b23b28f700f6b7517389c52b131292e22fc9c  attack/compromised-scada/attack logs/03-15-2023/03-15-2023-1.csv
    a2051f588d19a0a6c8513f671cfd9c4d0c239e21acd73c3d660d8c8710f1af66  attack/compromised-scada/attack logs/03-14-2023/03-14-2023-2.csv
    2f77392786da164629e3051bd65fceb1557aa4cfe44571298360fa6ce5a67060  attack/compromised-scada/attack logs/03-14-2023/03-14-2023-3.csv
    75069d3594cb8d8b96e8c901b4f849470bff47b110382bb2b2c235f504226786  attack/external/external-attacker/attacker logs/02-01-2023/02-01-2023-1.csv


## Checking my parser against Wireshark

I counted the Modbus requests and responses in three captures with my parser and with
tshark (Wireshark 4.2.2).

- normal-13: both found 110,326 requests and 110,320 responses, the same for every function code.
- compromised SCADA: both found 82,170 responses. For requests mine found 124,246 and
  tshark 123,976, so mine has 270 more (all in function codes 1 to 4).
- external: both found 35,966 responses. For requests mine found 101,600 and tshark
  101,599, one more (function code 2).
