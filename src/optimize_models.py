
from pathlib import Path
import json
import time
import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline

from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    fbeta_score,
    confusion_matrix,
    precision_recall_curve
)

# --------------------------------------------------
# PATH CONFIGURATION
# --------------------------------------------------

DATA_FILE = Path("dataset/processed/train_binary.csv")

MODEL_DIR = Path("models/optimized")
REPORT_DIR = Path("reports/optimization")

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# --------------------------------------------------
# FEATURE CONFIGURATION
# --------------------------------------------------

CATEGORICAL_FEATURES = [
    "protocol_type",
    "service",
    "flag"
]

NUMERIC_FEATURES = [
    "duration", "src_bytes", "dst_bytes", "land",
    "wrong_fragment", "urgent", "hot",
    "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate"
]

FEATURES = CATEGORICAL_FEATURES + NUMERIC_FEATURES
TARGET = "target"


# --------------------------------------------------
# PREPROCESSING
# --------------------------------------------------

def build_preprocessor():

    numeric_transformer = StandardScaler()

    categorical_transformer = OneHotEncoder(
        handle_unknown="ignore"
    )

    return ColumnTransformer(
        transformers=[
            ("numeric", numeric_transformer, NUMERIC_FEATURES),
            ("categorical", categorical_transformer, CATEGORICAL_FEATURES)
        ]
    )


# --------------------------------------------------
# THRESHOLD OPTIMIZATION
# --------------------------------------------------

def find_best_threshold(y_true, probabilities):

    precision, recall, thresholds = precision_recall_curve(
        y_true,
        probabilities
    )

    # F2 gives recall greater importance than precision.
    denominator = (4 * precision[:-1]) + recall[:-1]

    f2_scores = np.divide(
        5 * precision[:-1] * recall[:-1],
        denominator,
        out=np.zeros_like(denominator),
        where=denominator != 0
    )

    best_index = int(np.argmax(f2_scores))

    return (
        float(thresholds[best_index]),
        float(f2_scores[best_index])
    )


# --------------------------------------------------
# EVALUATION
# --------------------------------------------------

def evaluate_model(name, model, X_val, y_val):

    probabilities = model.predict_proba(X_val)[:, 1]

    threshold, threshold_f2 = find_best_threshold(
        y_val,
        probabilities
    )

    predictions = (probabilities >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_val,
        predictions,
        labels=[0, 1]
    ).ravel()

    accuracy = accuracy_score(y_val, predictions)

    precision = precision_score(
        y_val, predictions, zero_division=0
    )

    recall = recall_score(
        y_val, predictions, zero_division=0
    )

    f1 = f1_score(
        y_val, predictions, zero_division=0
    )

    f2 = fbeta_score(
        y_val, predictions, beta=2, zero_division=0
    )

    fpr = fp / (fp + tn) if (fp + tn) else 0
    fnr = fn / (fn + tp) if (fn + tp) else 0

    print("\n" + "=" * 60)
    print(name.upper())
    print("=" * 60)

    print("Optimized threshold:", round(threshold, 4))
    print("Accuracy:", round(accuracy, 4))
    print("Attack precision:", round(precision, 4))
    print("Attack recall:", round(recall, 4))
    print("Attack F1-score:", round(f1, 4))
    print("Attack F2-score:", round(f2, 4))
    print("False positive rate:", round(fpr, 4))
    print("False negative rate:", round(fnr, 4))

    print("\nConfusion Matrix:")
    print([[tn, fp], [fn, tp]])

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


# --------------------------------------------------
# MAIN OPTIMIZATION
# --------------------------------------------------

def main():

    print("=" * 60)
    print("AI INTRUSION DETECTION - MODEL OPTIMIZATION")
    print("=" * 60)

    if not DATA_FILE.exists():
        raise FileNotFoundError(DATA_FILE)

    df = pd.read_csv(DATA_FILE)

    X = df[FEATURES]
    y = df[TARGET].astype(int)

    # Reserve 20% for validation.
    X_train, X_val, y_train, y_val = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("\nTraining records:", len(X_train))
    print("Validation records:", len(X_val))
    print("Input features:", len(FEATURES))

    print("\nTraining class distribution:")
    print(y_train.value_counts().rename({
        0: "Normal",
        1: "Attack"
    }))

    # Class-weighted candidate models.
    models = {
        "Balanced Logistic Regression": LogisticRegression(
            max_iter=1000,
            solver="lbfgs",
            class_weight="balanced",
            random_state=42
        ),

        "Balanced Decision Tree": DecisionTreeClassifier(
            max_depth=20,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=42
        ),

        "Balanced Random Forest": RandomForestClassifier(
            n_estimators=100,
            max_features="sqrt",
            class_weight="balanced_subsample",
            n_jobs=2,
            random_state=42
        )
    }

    results = []
    fitted_models = {}

    for name, classifier in models.items():

        print("\nTraining:", name)

        pipeline = Pipeline([
            ("preprocessor", build_preprocessor()),
            ("classifier", classifier)
        ])

        start = time.time()

        pipeline.fit(X_train, y_train)

        elapsed = time.time() - start

        print("Training time:", round(elapsed, 2), "seconds")

        result = evaluate_model(
            name,
            pipeline,
            X_val,
            y_val
        )

        result["Training_Time_Seconds"] = elapsed

        results.append(result)
        fitted_models[name] = pipeline

        safe_name = name.lower().replace(" ", "_")

        joblib.dump(
            pipeline,
            MODEL_DIR / f"{safe_name}.joblib"
        )

        with open(
            MODEL_DIR / f"{safe_name}_threshold.json",
            "w"
        ) as file:
            json.dump(
                {"threshold": result["Threshold"]},
                file,
                indent=4
            )

    # --------------------------------------------------
    # COMPARISON
    # --------------------------------------------------

    comparison = pd.DataFrame(results)

    comparison = comparison.sort_values(
        by="F2_Score",
        ascending=False
    )

    comparison.to_csv(
        REPORT_DIR / "optimized_model_comparison.csv",
        index=False
    )

    print("\n" + "=" * 70)
    print("OPTIMIZED MODEL COMPARISON")
    print("=" * 70)

    print(comparison.to_string(index=False))

    # Select using validation F2-score.
    best_name = comparison.iloc[0]["Model"]
    best_result = comparison.iloc[0]

    best_model = fitted_models[best_name]
    best_threshold = float(best_result["Threshold"])

    joblib.dump(
        best_model,
        MODEL_DIR / "best_optimized_model.joblib"
    )

    with open(
        MODEL_DIR / "best_model_threshold.json",
        "w"
    ) as file:
        json.dump(
            {
                "model": best_name,
                "threshold": best_threshold,
                "selection_metric": "Validation Attack F2-score",
                "validation_f2_score": float(best_result["F2_Score"])
            },
            file,
            indent=4
        )

    print("\nSELECTED OPTIMIZED MODEL:", best_name)
    print("Selected threshold:", round(best_threshold, 4))
    print("Selection metric: Validation Attack F2-score")

    print("\nOptimization completed successfully.")


if __name__ == "__main__":
    main()