# Verified findings (generated from results/metrics.csv)

Every number below comes from the reproduction run with the original frozen configuration. The reproduction matched the archived run on all compared metric values (see reproduction/REPORT.txt, section 6).

## E1 - flooding (compromised SCADA, 0.1 s window)

| Detector | Episodes detected | TP bins | FP bins | FN bins | Precision | Recall | F1 | Raw alerts |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| L0@0.1s | 0/10 | 0 | 2 | 10 | 0.0% | 0.0% | 0.0% | 105 |
| L1@0.1s | 10/10 | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 579 |
| L2@0.1s | 10/10 | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 586 |
| L0@1s | 0/10 | 0 | 16 | 10 | 0.0% | 0.0% | 0.0% | 100 |
| L1@1s | 10/10 | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 521 |
| L2@1s | 10/10 | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% | 527 |

## E2 - suspicious writes

| Capture | Detector | Episodes | TP | FP | FN | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| compromised_scada | W0 | 579/579 | 614 | 222 | 0 | 73.4% | 100.0% | 84.7% |
| compromised_scada | W1 | 579/579 | 614 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| external | W0 | 17/17 | 95 | 64 | 0 | 59.7% | 100.0% | 74.8% |
| external | W1 | 16/17 | 94 | 0 | 1 | 100.0% | 98.9% | 99.5% |

| Benign capture | W0 false-alarm incidents | W1 false-alarm incidents |
|---|---:|---:|
| benign14 | 190 | 0 |
| benign15 | 504 | 0 |
| benign16 | 225 | 0 |
| benign17 | 386 | 0 |

## LEN

- compromised_scada: 9/9 episodes detected
- external: 1/1 episodes detected
- benign14-17: 0 false-alarm incidents in total

Units: *episodes* are attack-log events grouped by target and category (1 s gap); *bins* are 1-second intervals per source-destination pair; *incidents* are raw alerts merged with a 5 s gap. These are different quantities and must not be mixed.
