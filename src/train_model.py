
from pathlib import Path
import json
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

ROOT = Path(__file__).resolve().parents[1]

FEATURES = [
    "dur", "spkts", "dpkts",
    "sbytes", "dbytes", "rate"
]

print("Loading SentinelAI dataset...")

train = pd.read_csv(
    ROOT / "data/raw/UNSW_NB15_training-set.csv"
)

test = pd.read_csv(
    ROOT / "data/raw/UNSW_NB15_testing-set.csv"
)

# Prepare input features and labels
X_train = train[FEATURES]
y_train = train["label"]

X_test = test[FEATURES]
y_test = test["label"]

print("Training AI model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced"
)

model.fit(X_train, y_train)

print("Evaluating model...")

predictions = model.predict(X_test)

metrics = {
    "accuracy": accuracy_score(y_test, predictions),
    "precision": precision_score(y_test, predictions),
    "recall": recall_score(y_test, predictions),
    "f1_score": f1_score(y_test, predictions),
    "confusion_matrix": confusion_matrix(
        y_test, predictions, labels=[0, 1]
    ).tolist()
}

for name, value in metrics.items():
    print(f"{name}: {value}")

# Save the trained model
joblib.dump(
    {"model": model, "features": FEATURES},
    ROOT / "models/random_forest.pkl"
)

# Save evaluation results
with open(ROOT / "reports/model_metrics.json", "w") as file:
    json.dump(metrics, file, indent=4)

print("SentinelAI model training completed!")
