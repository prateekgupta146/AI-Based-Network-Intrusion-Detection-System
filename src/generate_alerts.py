
from pathlib import Path
from datetime import datetime, timezone
import json
import uuid

import joblib
import pandas as pd

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

MODEL_FILE = Path("models/optimized/best_optimized_model.joblib")
THRESHOLD_FILE = Path("models/optimized/best_model_threshold.json")

INPUT_FILE = Path("sample_data/sample_network_traffic.csv")
OUTPUT_DIR = Path("reports/alerts")

PREDICTIONS_FILE = OUTPUT_DIR / "traffic_predictions.csv"
ALERTS_FILE = OUTPUT_DIR / "generated_alerts.csv"


# --------------------------------------------------
# LOAD MODEL THRESHOLD
# --------------------------------------------------

def load_threshold():
    if not THRESHOLD_FILE.exists():
        raise FileNotFoundError(THRESHOLD_FILE)

    with open(THRESHOLD_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)

    def find_threshold(obj):
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key.lower() in {
                    "threshold",
                    "best_threshold",
                    "optimal_threshold"
                }:
                    if isinstance(value, (int, float)):
                        return float(value)

            for value in obj.values():
                result = find_threshold(value)
                if result is not None:
                    return result

        elif isinstance(obj, list):
            for value in obj:
                result = find_threshold(value)
                if result is not None:
                    return result

        return None

    threshold = find_threshold(data)

    if threshold is None or not 0 < threshold < 1:
        raise ValueError(
            "Could not identify a valid threshold in the threshold JSON."
        )

    return threshold


# --------------------------------------------------
# LOAD AND VALIDATE INPUT
# --------------------------------------------------

def load_traffic_data(model):
    if not INPUT_FILE.exists():
        raise FileNotFoundError(INPUT_FILE)

    df = pd.read_csv(INPUT_FILE)

    if df.empty:
        raise ValueError("Input CSV contains no traffic records.")

    expected_columns = list(
        model.named_steps["preprocessor"].feature_names_in_
    )

    missing = sorted(set(expected_columns) - set(df.columns))
    extra = sorted(set(df.columns) - set(expected_columns))

    if missing or extra:
        raise ValueError(
            f"Input feature mismatch.\n"
            f"Missing columns: {missing}\n"
            f"Unexpected columns: {extra}"
        )

    # Ensure the same feature order used during training.
    df = df[expected_columns].copy()

    return df


# --------------------------------------------------
# ASSIGN TRIAGE PRIORITY
# --------------------------------------------------

def assign_priority(confidence):
    if confidence >= 0.85:
        return "High"
    elif confidence >= 0.65:
        return "Medium"
    else:
        return "Low"


# --------------------------------------------------
# DETECTION ENGINE
# --------------------------------------------------

def main():
    print("=" * 65)
    print("AI-BASED NETWORK INTRUSION DETECTION ENGINE")
    print("=" * 65)

    if not MODEL_FILE.exists():
        raise FileNotFoundError(MODEL_FILE)

    print("\n[1] Loading optimized detection model...")
    model = joblib.load(MODEL_FILE)

    print("[2] Loading validation threshold...")
    threshold = load_threshold()
    print(f"Detection threshold: {threshold:.4f}")

    print("[3] Loading network traffic...")
    traffic = load_traffic_data(model)
    print(f"Records loaded: {len(traffic)}")

    print("[4] Analyzing network traffic...")
    probabilities = model.predict_proba(traffic)[:, 1]
    predictions = (probabilities >= threshold).astype(int)

    results = traffic.copy()
    results["attack_probability"] = probabilities
    results["predicted_class"] = predictions
    results["prediction_label"] = [
        "Potential Attack" if value == 1 else "Normal"
        for value in predictions
    ]

    results["analysis_timestamp_utc"] = (
        datetime.now(timezone.utc).isoformat()
    )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Save all predictions.
    results.to_csv(PREDICTIONS_FILE, index=False)

    # Create SOC-style alerts for predicted attacks only.
    alert_rows = results[results["predicted_class"] == 1].copy()

    if not alert_rows.empty:
        alert_rows.insert(
            0,
            "alert_id",
            [
                f"NIDS-{uuid.uuid4().hex[:10].upper()}"
                for _ in range(len(alert_rows))
            ]
        )

        alert_rows["triage_priority"] = (
            alert_rows["attack_probability"].apply(assign_priority)
        )

        alert_rows["alert_status"] = "New"
        alert_rows["investigation_note"] = (
            "Potential network intrusion detected. "
            "Analyst review required."
        )

    alert_rows.to_csv(ALERTS_FILE, index=False)

    # --------------------------------------------------
    # SUMMARY
    # --------------------------------------------------

    total = len(results)
    attack_count = int(predictions.sum())
    normal_count = total - attack_count

    print("\n" + "=" * 65)
    print("DETECTION SUMMARY")
    print("=" * 65)

    print(f"Total records analyzed : {total}")
    print(f"Potential attacks      : {attack_count}")
    print(f"Normal records         : {normal_count}")

    print("\nAlert triage priorities:")
    if attack_count:
        print(
            alert_rows["triage_priority"]
            .value_counts()
            .to_string()
        )
    else:
        print("No potential attack alerts generated.")

    print("\nReports generated:")
    print("Predictions:", PREDICTIONS_FILE)
    print("Alerts:", ALERTS_FILE)

    print("\nDetection analysis completed successfully.")


if __name__ == "__main__":
    main()