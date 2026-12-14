
from pathlib import Path
import json
import joblib
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    fbeta_score,
    confusion_matrix,
    classification_report
)

MODEL_DIR = Path("models/optimized")
DATA_FILE = Path("dataset/processed/test_binary.csv")
REPORT_DIR = Path("reports/optimization")

REPORT_DIR.mkdir(parents=True, exist_ok=True)

MODELS = {
    "Balanced Logistic Regression": (
        "balanced_logistic_regression.joblib",
        "balanced_logistic_regression_threshold.json"
    ),
    "Balanced Decision Tree": (
        "balanced_decision_tree.joblib",
        "balanced_decision_tree_threshold.json"
    ),
    "Balanced Random Forest": (
        "balanced_random_forest.joblib",
        "balanced_random_forest_threshold.json"
    )
}


def evaluate(name, model_file, threshold_file, X_test, y_test):

    model = joblib.load(MODEL_DIR / model_file)

    with open(MODEL_DIR / threshold_file, "r") as file:
        threshold = json.load(file)["threshold"]

    probabilities = model.predict_proba(X_test)[:, 1]

    predictions = (probabilities >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    ).ravel()

    accuracy = accuracy_score(y_test, predictions)
    precision = precision_score(y_test, predictions, zero_division=0)
    recall = recall_score(y_test, predictions, zero_division=0)
    f1 = f1_score(y_test, predictions, zero_division=0)
    f2 = fbeta_score(y_test, predictions, beta=2, zero_division=0)

    fpr = fp / (fp + tn) if (fp + tn) else 0
    fnr = fn / (fn + tp) if (fn + tp) else 0

    print("\n" + "=" * 60)
    print(name.upper(), "- INDEPENDENT TEST EVALUATION")
    print("=" * 60)

    print("Validation threshold:", round(threshold, 4))
    print("Accuracy:", round(accuracy, 4))
    print("Attack precision:", round(precision, 4))
    print("Attack recall:", round(recall, 4))
    print("Attack F1-score:", round(f1, 4))
    print("Attack F2-score:", round(f2, 4))
    print("False positive rate:", round(fpr, 4))
    print("False negative rate:", round(fnr, 4))

    print("\nConfusion Matrix:")
    print([[tn, fp], [fn, tp]])

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            labels=[0, 1],
            target_names=["Normal", "Attack"],
            zero_division=0
        )
    )

    return {
        "Model": name,
        "Threshold": threshold,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1_Score": f1,
        "F2_Score": f2,
        "False_Positive_Rate": fpr,
        "False_Negative_Rate": fnr,
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
        "TP": int(tp)
    }


def main():

    print("=" * 65)
    print("INDEPENDENT TEST DATASET EVALUATION")
    print("=" * 65)

    if not DATA_FILE.exists():
        raise FileNotFoundError(DATA_FILE)

    test = pd.read_csv(DATA_FILE)

    X_test = test.drop(
        columns=["attack_type", "target"]
    )

    y_test = test["target"].astype(int)

    print("Test records:", len(X_test))
    print("Input features:", X_test.shape[1])

    results = []

    for name, files in MODELS.items():

        result = evaluate(
            name,
            files[0],
            files[1],
            X_test,
            y_test
        )

        results.append(result)

    comparison = pd.DataFrame(results)

    comparison = comparison.sort_values(
        by="F2_Score",
        ascending=False
    )

    comparison.to_csv(
        REPORT_DIR / "independent_test_comparison.csv",
        index=False
    )

    print("\n" + "=" * 65)
    print("FINAL INDEPENDENT TEST COMPARISON")
    print("=" * 65)

    print(comparison.to_string(index=False))

    print("\nReport saved:")
    print(REPORT_DIR / "independent_test_comparison.csv")


if __name__ == "__main__":
    main()