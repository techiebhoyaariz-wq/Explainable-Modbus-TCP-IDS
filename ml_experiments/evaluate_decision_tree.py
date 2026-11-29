
import csv
import sys

from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.metrics import classification_report, confusion_matrix

# Training and testing MUST use different captures
if len(sys.argv) != 3:
    print("Usage: python evaluate_decision_tree.py TRAIN.csv TEST.csv")
    sys.exit()

train_file = sys.argv[1]
test_file = sys.argv[2]

if train_file == test_file:
    print("Error: Training and testing must use different files")
    sys.exit()

feature_names = ["request_count", "write_count", "read_count"]

def load_data(filename):
    X = []
    y = []

    with open(filename, newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            
            if row["label"] not in ("0", "1"):
                raise ValueError("Invalid or missing attack label")

            X.append([
                int(row["request_count"]),
                int(row["write_count"]),
                int(row["read_count"])
            ])

            y.append(int(row["label"]))

    return X, y

X_train, y_train = load_data(train_file)
X_test, y_test = load_data(test_file)

if len(set(y_train)) != 2:
    raise ValueError("Training requires both benign and attack examples")

print("Training windows:", len(X_train))
print("Testing windows:", len(X_test))

#Train the interpretable Decision Tree
model = DecisionTreeClassifier(
    max_depth=3,
    min_samples_leaf=5,
    random_state=42
)

model.fit(X_train, y_train)

#Test it on unseen captures
predictions = model.predict(X_test)

print("\nDECISION TREE PERFORMANCE")
print(classification_report(
    y_test,
    predictions,
    labels=[0, 1],
    target_names=["Benign", "Attack"],
    zero_division=0
))

print("Confusion matrix:")
print(confusion_matrix(y_test, predictions, labels=[0, 1]))

#Rules extracted
rules = export_text(model, feature_names=feature_names)

print("\nLEARNED RULES")
print(rules)

with open("verified_decision_tree_rules.txt", "w") as file:
    file.write(rules)
