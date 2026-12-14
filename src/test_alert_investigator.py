
from pathlib import Path

import joblib
import pandas as pd

from alert_investigator import investigate_alert

MODEL_FILE = Path("models/optimized/best_optimized_model.joblib")
ALERTS_FILE = Path("reports/alerts/generated_alerts.csv")


def main():
    model = joblib.load(MODEL_FILE)
    alerts = pd.read_csv(ALERTS_FILE)

    if alerts.empty:
        print("No alerts available.")
        return

    selected_alert = alerts.iloc[0]

    result = investigate_alert(model, selected_alert)

    print("=" * 65)
    print("INTERACTIVE ALERT INVESTIGATION MODULE TEST")
    print("=" * 65)

    print("Alert ID:", result["alert_id"])
    print("Prediction:", result["prediction"])
    print("Model attack score:", result["attack_score"])
    print("Triage priority:", result["triage_priority"])

    print("\nDECISION TREE CONDITIONS")
    print(result["conditions"].to_string(index=False))

    print("\nORIGINAL NETWORK FEATURES")
    print(result["network_features"].T.to_string())

    print("\nInvestigation module test completed.")


if __name__ == "__main__":
    main()