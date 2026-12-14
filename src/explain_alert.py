
from pathlib import Path

import joblib
import pandas as pd

MODEL_FILE = Path("models/optimized/best_optimized_model.joblib")
PREDICTIONS_FILE = Path("reports/alerts/traffic_predictions.csv")


def explain_alert(alert_id):
    if not MODEL_FILE.exists():
        raise FileNotFoundError(MODEL_FILE)

    if not PREDICTIONS_FILE.exists():
        raise FileNotFoundError(PREDICTIONS_FILE)

    print("=" * 65)
    print("SOC ALERT INVESTIGATION - DECISION TREE EXPLANATION")
    print("=" * 65)

    model = joblib.load(MODEL_FILE)
    predictions = pd.read_csv(PREDICTIONS_FILE)

    alert = predictions[
        (predictions["alert_id"] == alert_id)
        if "alert_id" in predictions.columns
        else predictions["predicted_class"] == 1
    ]

    # Alert IDs are stored in generated_alerts.csv.
    if "alert_id" not in predictions.columns:
        alerts_file = Path("reports/alerts/generated_alerts.csv")
        alerts = pd.read_csv(alerts_file)

        selected = alerts[alerts["alert_id"] == alert_id]

        if selected.empty:
            raise ValueError(f"Alert not found: {alert_id}")

        # Match the selected alert to its traffic record.
        feature_columns = list(
            model.named_steps["preprocessor"].feature_names_in_
        )

        alert = predictions[
            (predictions[feature_columns].astype(str) ==
             selected.iloc[0][feature_columns].astype(str)).all(axis=1)
        ]

    if alert.empty:
        raise ValueError(f"Could not locate traffic record for {alert_id}")

    feature_columns = list(
        model.named_steps["preprocessor"].feature_names_in_
    )

    raw_features = alert.iloc[[0]][feature_columns]

    preprocessor = model.named_steps["preprocessor"]
    classifier = model.named_steps["classifier"]

    transformed = preprocessor.transform(raw_features)
    feature_names = preprocessor.get_feature_names_out()

    path = classifier.decision_path(transformed)
    node_indices = path.indices[
        path.indptr[0]:path.indptr[1]
    ]

    print(f"\nAlert ID: {alert_id}")
    print(
        "Model prediction:",
        "Potential Attack"
    )
    print(
        "Model attack probability:",
        f"{alert.iloc[0]['attack_probability']:.4f}"
    )

    print("\nDECISION TREE CONDITIONS")
    print("-" * 65)

    conditions = []

    for node in node_indices:
        feature_index = classifier.tree_.feature[node]

        # Leaf nodes have no splitting feature.
        if feature_index < 0:
            continue

        threshold = classifier.tree_.threshold[node]
        feature_name = feature_names[feature_index]
        actual_value = float(transformed[0, feature_index])

        operator = "<=" if actual_value <= threshold else ">"

        condition = (
            f"{feature_name} = {actual_value:.4f} "
            f"{operator} {threshold:.4f}"
        )

        conditions.append(condition)
        print(f"- {condition}")

    print("\nTotal decision conditions:", len(conditions))

    print(
        "\nNote: These are the model's decision-path conditions, "
        "not proof of malicious activity."
    )


if __name__ == "__main__":
    alerts_file = Path("reports/alerts/generated_alerts.csv")
    alerts = pd.read_csv(alerts_file)

    if alerts.empty:
        print("No alerts available for investigation.")
    else:
        first_alert_id = alerts.iloc[0]["alert_id"]
        explain_alert(first_alert_id)