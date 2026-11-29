# Parser cross-check: our decoder vs Wireshark/tshark

tshark: `TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).`

Requests = Modbus PDUs sent to TCP port 502; responses = PDUs sent from port 502. Counted per function code (exceptions folded into their base code).

## benign13 (`benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap`)

| Function code | Requests (ours) | Requests (tshark) | Responses (ours) | Responses (tshark) |
|---:|---:|---:|---:|---:|
| 1 | 43,986 | 43,986 | 43,984 | 43,984 |
| 2 | 21,991 | 21,991 | 21,991 | 21,991 |
| 3 | 22,027 | 22,027 | 22,023 | 22,023 |
| 4 | 21,995 | 21,995 | 21,995 | 21,995 |
| 5 | 111 | 111 | 111 | 111 |
| 6 | 216 | 216 | 216 | 216 |
| **total** | **110,326** | **110,326** | **110,320** | **110,320** |

## scada0 (`attack/compromised-scada/scada-hmi/scada-hmi-network-capture/veth291ab9a-0.pcap`)

| Function code | Requests (ours) | Requests (tshark) | Responses (ours) | Responses (tshark) |
|---:|---:|---:|---:|---:|
| 1 | 23,174 | 23,113 | 22,845 | 22,845 |
| 2 | 11,770 | 11,709 | 11,410 | 11,410 |
| 3 | 15,594 | 15,520 | 11,457 | 11,457 |
| 4 | 11,835 | 11,761 | 11,451 | 11,451 |
| 5 | 61,727 | 61,727 | 24,861 | 24,861 |
| 6 | 146 | 146 | 146 | 146 |
| **total** | **124,246** | **123,976** | **82,170** | **82,170** |

## ext0 (`attack/external/ied1a/ied1a-network-capture/veth4edc015-0.pcap`)

| Function code | Requests (ours) | Requests (tshark) | Responses (ours) | Responses (tshark) |
|---:|---:|---:|---:|---:|
| 1 | 14,361 | 14,361 | 14,354 | 14,354 |
| 2 | 7,200 | 7,199 | 7,177 | 7,177 |
| 3 | 7,195 | 7,195 | 7,192 | 7,192 |
| 4 | 7,223 | 7,223 | 7,178 | 7,178 |
| 5 | 65,598 | 65,598 | 42 | 42 |
| 6 | 23 | 23 | 23 | 23 |
| **total** | **101,600** | **101,599** | **35,966** | **35,966** |

Differences, where present, should be explained (e.g. tshark not decoding deliberately malformed or truncated messages, or handling of stacked PDUs) before being reported.
