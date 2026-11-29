# Decision Tree feasibility experiment: results

**What this is:** a test of whether a small decision tree can learn a *readable rule* from
per-window traffic counts. **What it is not:** a validated attack detector.

The training labels are **provisional**. `train_decision_tree.py` labels a 0.1-second window
as 1 when `request_count >= 3` and 0 otherwise, then trains the tree on those labels. So the tree
can only re-learn that same threshold, and accuracy against these labels says nothing about real
attacks. Real labels would have to come from the dataset's attack logs, with training and testing
on different captures (`evaluate_decision_tree.py` is written for that, but no labelled
`TRAIN.csv`/`TEST.csv` exists yet).

## How it was run

```
./demo.sh ml
```
which runs, from a scratch folder on the local disk (`~/.cache/modbus-ids/ml_run/`):
1. `ml_experiments/decision_tree_experiment.py`: reads `modbus_records.csv` (output of my
   original parser) and writes `ml_features.csv` (per source, destination and 0.1 s window:
   request, write and read counts).
2. `ml_experiments/train_decision_tree.py`: trains `DecisionTreeClassifier(max_depth=3)` and
   prints the learned rules.

## Output (copied unchanged from the run on 2026-11-29 18:05)

```
Done! Total windows: 28184
Total windows: 28184
Provisional suspicious windows: 4901
Provisional normal windows: 23283

LEARNED DECISION TREE RULES
|--- request_count <= 2.50
|   |--- class: 0
|--- request_count >  2.50
|   |--- class: 1

Rules saved to decision_tree_rules.txt
```

## Learned rules (`decision_tree_rules.txt`)

```
|--- request_count <= 2.50
|   |--- class: 0
|--- request_count >  2.50
|   |--- class: 1
```

## Inputs

| file | SHA-256 |
|---|---|
| `modbus_records.csv` | `8c747abfc63ca22c4de8a3dc159d586e9de5a3839fa78fd2bd79c816a116c882` |
| `ml_features.csv` (generated) | `13471873b50a260c3d03e3a807e78f97af83b6c3679e2e41c1e4a8f31fa51423` |
