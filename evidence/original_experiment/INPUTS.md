# Experiment inputs

All captures come from CICModbusDataset2023. Paths are relative to the dataset's `Modbus Dataset/` folder.

| Prefix | Role | Capture point | PCAP | SHA-256 | Requests | Duration (h) |
|---|---|---|---|---|---:|---:|
| benign13 | calibration only | SCADA HMI | `benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap` | `64d569e47bd9a4e0d03d34a426b57b2e3d07698daf7594f6499fafb0bcc22c18` | 110,326 | 10.74 |
| benign14 | benign14 - seen during design in audit Test C (its false alarms motivated the 0.1 s window) - NOT leakage-free | SCADA HMI | `benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap` | `0792a25357f036e2d5349e0ff69b1b722cb8e99b2678bb0c7709aef586f9b161` | 110,337 | 10.76 |
| benign15 | benign15 - run once in Test C at 1 s only; did not influence design | SCADA HMI | `benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap` | `5968d38c5cc52c7e469d94abae41a542ed6f19065c5b845e2b4cc4e80f4d0333` | 110,317 | 10.49 |
| benign16 | benign16 - clean held-out, never inspected | SCADA HMI | `benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap` | `eb72855d4244ae04604cff1acc6165091d5196b458d3f7f74331631810a538b0` | 110,353 | 10.46 |
| benign17 | benign17 - clean held-out, never inspected | SCADA HMI | `benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-17.pcap` | `4dcb9e8dcad706afe6a00f9523a311c96a2f5c94d1e880cfc55d9f2dace9db69` | 110,335 | 10.45 |
| scada0 | compromised_scada - attacker uses the legitimate SCADA IP; primary attack test | SCADA HMI | `attack/compromised-scada/scada-hmi/scada-hmi-network-capture/veth291ab9a-0.pcap` | `a17daaa93177e0287282dcf5898a2ba2352b381608136d0ff61a32087c260ce3` | 124,246 | 8.35 |
| ext0 | external - attacker has its own IP; reported separately (source IP is a confounder) | IED1A (185.175.0.4) | `attack/external/ied1a/ied1a-network-capture/veth4edc015-0.pcap` | `919e99ca82b07a19f5c6ff4339a99aedf6fc04cebe98bdb9b11388651b0b27b5` | 101,600 | 10.22 |

| Attack log (data/logs/) | SHA-256 |
|---|---|
| compromised-scada_03-14-2023-2.csv | `a2051f588d19a0a6c8513f671cfd9c4d0c239e21acd73c3d660d8c8710f1af66` |
| compromised-scada_03-14-2023-3.csv | `2f77392786da164629e3051bd65fceb1557aa4cfe44571298360fa6ce5a67060` |
| compromised-scada_03-15-2023-1.csv | `0703d796f3e9623d1368cef9b60b23b28f700f6b7517389c52b131292e22fc9c` |
| external_02-01-2023-1.csv | `75069d3594cb8d8b96e8c901b4f849470bff47b110382bb2b2c235f504226786` |

Frozen config `config/frozen_config.json` SHA-256 `ec19d423083950bfe8f9c548a1d34cbe128c74a8998aec7668e8af6f9f90b4f4`.

Note: benign and compromised-SCADA captures are taken at the SCADA HMI. The external attacker (185.175.0.7) talks directly to IED1A, which the SCADA HMI capture cannot see, so the external evaluation uses the IED1A capture.
