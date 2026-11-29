# Results - Modbus TCP explainable detection prototype

Generated from `results/metrics.csv`. Frozen config SHA-256 `ec19d423083950bfe8f9c548a1d34cbe128c74a8998aec7668e8af6f9f90b4f4`; Python 3.12.3, pandas 3.0.5, Scapy 2.8.0; detection + evaluation runtime 51.0 s, peak memory 880 MB.

Calibration: benign `scada-hmi` file 13 only (110,326 requests, 10.74 h). Thresholds = calibration maximum + 1:

| Detector | Feature | Threshold (0.1 s) | Threshold (1 s) |
| L0 | all TCP packets | 458 | 458 |
| L1 | TCP data packets | 7 | 7 |
| L2 | Modbus requests | 7 | 7 |
| W1 | write burst | 2 per 0.1 s | - |

Benign test files: **16 and 17 are clean** (never inspected before this run); 15 was run once in audit Test C at 1 s; **14 is not leakage-free** (its false alarms motivated the 0.1 s window).

 E1 - Query flooding: does Modbus parsing beat generic traffic rates?

| Detector | Clean benign 16 | Clean benign 17 | Benign 15 | Benign 14 (seen) | Compromised SCADA floods | External floods |
| L0@0.1s | 0 (0.00/h) | 2 (0.19/h) | 0 (0.00/h) | 0 (0.00/h) | 0/10 episodes | 0/1 episodes |
| L1@0.1s | 0 (0.00/h) | 0 (0.00/h) | 0 (0.00/h) | 0 (0.00/h) | 10/10 episodes | 1/1 episodes |
| L2@0.1s | 0 (0.00/h) | 0 (0.00/h) | 0 (0.00/h) | 0 (0.00/h) | 10/10 episodes | 1/1 episodes |
| L0@1s | 0 (0.00/h) | 2 (0.19/h) | 0 (0.00/h) | 0 (0.00/h) | 0/10 episodes | 0/1 episodes |
| L1@1s | 0 (0.00/h) | 0 (0.00/h) | 0 (0.00/h) | 5 (0.47/h) | 10/10 episodes | 1/1 episodes |
| L2@1s | 0 (0.00/h) | 0 (0.00/h) | 0 (0.00/h) | 5 (0.47/h) | 10/10 episodes | 1/1 episodes |

Benign columns: false-alarm incidents (per hour). Attack columns: flood episodes detected / observed on the wire.

Bin-level (1 s bins, compromised SCADA): **L0@0.1s** TP 0 / FP 2 / FN 10 (P 0.000, R 0.000); **L1@0.1s** TP 10 / FP 0 / FN 0 (P 1.000, R 1.000); **L2@0.1s** TP 10 / FP 0 / FN 0 (P 1.000, R 1.000)

E2 - Suspicious writes: does protocol context reduce false alarms?

| Detector | Clean benign 16 | Clean benign 17 | Benign 15 | Benign 14 | Compromised SCADA brute force | External brute force |
| W0 | 225 (21.59/h) | 386 (37.05/h) | 504 (48.20/h) | 190 (17.71/h) | 579/579 episodes | 17/17 episodes |
| W1 | 0 (0.00/h) | 0 (0.00/h) | 0 (0.00/h) | 0 (0.00/h) | 579/579 episodes | 16/17 episodes |

Bin-level: **compromised_scada W0** TP 614 / FP 222 / FN 0 (P 0.734, R 1.000); **compromised_scada W1** TP 614 / FP 0 / FN 0 (P 1.000, R 1.000); **external W0** TP 95 / FP 64 / FN 0 (P 0.597, R 1.000); **external W1** TP 94 / FP 0 / FN 1 (P 1.000, R 0.989)

Specification rule - malformed length (MB-LEN-001)

| Capture | Episodes detected / observed | Bins | Benign false alarms (all 4 files) |
| compromised_scada | 9/9 | TP 9 / FP 0 / FN 0 (P 1.000, R 1.000) | 0 |
| external | 1/1 | TP 1 / FP 0 / FN 0 (P 1.000, R 1.000) | 0 |

## Alert volume (compromised SCADA)

| Detector | Raw alerts | Incidents (5 s merge) |
| L1@0.1s | 579 | 34 |
| L2@0.1s | 586 | 41 |
| W0 | 800 | 246 |
| W1 | 579 | 24 |
| LEN | 9 | 9 |

## Example alerts (verbatim)

- **compromised_scada | L2@0.1s**: 20 Modbus requests from 185.175.0.3 to 185.175.0.4 within 0.1 s (threshold 7 = benign maximum 6 + 1). Function codes {1: 5, 2: 5, 3: 5, 4: 5}; 16 requests were stacked in shared TCP segments.
- **compromised_scada | W1**: 1047 suspicious write(s) from 185.175.0.3 to 185.175.0.4: 1047 x write to (FC5, address 1) never seen for 185.175.0.4 in calibration, 1047 x illegal value for FC5, 1046 x write burst >= 2 per 0.1 s. Function codes {5: 1047}, addresses {1: 1047}, values {65535: 1047}.
- **external | LEN**: 1 malformed Modbus message(s) from 185.175.0.7 to 185.175.0.4. Reason: 1 x Declared MBAP length exceeds available message data. Example frame: 366044, MBAP length 12.
- **benign17 | L0@0.1s**: 460 TCP packets from 185.175.0.3 to 185.175.0.4:502 within 0.1 s (threshold 458 = benign maximum 457 + 1). This detector does not read Modbus content.
