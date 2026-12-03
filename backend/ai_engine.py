
from pathlib import Path
from functools import lru_cache

import joblib
import pandas as pd
import numpy as np

ROOT = Path(__file__).resolve().parents[1]

MODEL_PATH = ROOT / "models/random_forest.pkl"

FEATURES = [
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate"
]


@lru_cache(maxsize=1)
def load_model():

    bundle = joblib.load(MODEL_PATH)

    model = bundle["model"]
    features = bundle["features"]

    if list(features) != FEATURES:
        raise ValueError("Model features do not match")

    return model, features


def classify_flow(flow_features, threshold=0.5):

    model, features = load_model()

    values = {
        name: float(flow_features[name])
        for name in features
    }

    x = pd.DataFrame(
        [values],
        columns=features
    )

    if not np.isfinite(x.to_numpy()).all():
        raise ValueError("Invalid network features")

    if (x.to_numpy() < 0).any():
        raise ValueError("Negative network features")

    attack_index = list(model.classes_).index(1)

    score = float(
        model.predict_proba(x)[0][attack_index]
    )

    suspicious = score >= threshold

    if not suspicious:
        severity = "Normal"
    elif score >= 0.90:
        severity = "Critical"
    elif score >= 0.75:
        severity = "High"
    else:
        severity = "Medium"

    return {
        "prediction": int(suspicious),
        "score": score,
        "severity": severity,
        "status": (
            "Suspicious"
            if suspicious
            else "Normal"
        ),
        "threshold": threshold,
        "experimental": True
    }
