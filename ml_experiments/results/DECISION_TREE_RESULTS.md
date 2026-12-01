# Decision Tree experiment

I wanted to see if a small decision tree could learn a readable rule from per-window
traffic counts. It is not a tested attack detector.

The labels are provisional. `train_decision_tree.py` labels a 0.1 second window as
suspicious (1) if it has 3 or more requests and normal (0) otherwise, then trains the tree
on those labels. So the tree can only learn that same rule back, and its accuracy on these
labels says nothing about real attacks. Proper labels would have to come from the attack
logs, and it would need training and testing on different captures
(`evaluate_decision_tree.py` is written for that, but I don't have labelled train and test
files yet).

How it runs (`./demo.sh ml` does both):

1. `decision_tree_experiment.py` reads `test_run/modbus_records.csv` (from my original
   parser) and writes `ml_features.csv`: request, write and read counts for each source,
   destination and 0.1 s window.
2. `train_decision_tree.py` trains `DecisionTreeClassifier(max_depth=3)` and prints the rules.

Output from my run on 29 Nov 2026:

```
Total windows: 28184
Provisional suspicious windows: 4901
Provisional normal windows: 23283

LEARNED DECISION TREE RULES
|--- request_count <= 2.50
|   |--- class: 0
|--- request_count >  2.50
|   |--- class: 1
```

SHA-256 of the input and the generated features:

    8c747abfc63ca22c4de8a3dc159d586e9de5a3839fa78fd2bd79c816a116c882  modbus_records.csv
    13471873b50a260c3d03e3a807e78f97af83b6c3679e2e41c1e4a8f31fa51423  ml_features.csv
