
import csv
from sklearn.tree import DecisionTreeClassifier, export_text


X = []
y = []

with open("ml_features.csv", "r") as file:
    reader = csv.DictReader(file)

    for row in reader:
        request_count = int(row["request_count"])
        write_count = int(row["write_count"])
        read_count = int(row["read_count"])

        if request_count >= 3:
            label = 1
        else:
            label = 0

        X.append([request_count, write_count, read_count])
        y.append(label)

print("Total windows:", len(X))
print("Provisional suspicious windows:", y.count(1))
print("Provisional normal windows:", y.count(0))

# Creating a small, interpretable Decision Tree
model = DecisionTreeClassifier(
    max_depth=3,
    random_state=42
)

#Learn from the provisional examples
model.fit(X, y)

# Extract the rules
feature_names = [
    "request_count",
    "write_count",
    "read_count"
]

rules = export_text(
    model,
    feature_names=feature_names
)

print("\nLEARNED DECISION TREE RULES")
print(rules)

with open("decision_tree_rules.txt", "w") as file:
    file.write(rules)

print("Rules saved to decision_tree_rules.txt")
