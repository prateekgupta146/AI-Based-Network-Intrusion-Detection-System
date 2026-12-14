
from pathlib import Path
import time
import joblib
import pandas as pd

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
    confusion_matrix,
    classification_report
)

# --------------------------------------------------
# PATH CONFIGURATION
# --------------------------------------------------

DATA_DIR = Path("dataset/processed")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports/models")

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

TRAIN_FILE = DATA_DIR / "train_binary.csv"
TEST_FILE = DATA_DIR / "test_binary.csv"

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


def load_data():

    print("Loading processed datasets...")

    train = pd.read_csv(TRAIN_FILE)
    test = pd.read_csv(TEST_FILE)

    X_train = train[FEATURES]
    y_train = train[TARGET].astype(int)

    X_test = test[FEATURES]
    y_test = test[TARGET].astype(int)

    if set(y_train.unique()) != {0, 1}:
        raise ValueError("Unexpected training target values.")

    if set(y_test.unique()) != {0, 1}:
        raise ValueError("Unexpected testing target values.")

    print("Training records:", len(X_train))
    print("Testing records:", len(X_test))
    print("Input features:", len(FEATURES))

    return X_train, y_train, X_test, y_test


def build_preprocessor():

    numeric_transformer = StandardScaler()

    categorical_transformer = OneHotEncoder(
        handle_unknown="ignore"
    )

    preprocessor = ColumnTransformer(
        transformers=[
            ("numeric", numeric_transformer, NUMERIC_FEATURES),
            ("categorical", categorical_transformer, CATEGORICAL_FEATURES)
        ]
    )

    return preprocessor


def evaluate_model(name, model, X_test, y_test):

    predictions = model.predict(X_test)

    accuracy = accuracy_score(y_test, predictions)
    precision = precision_score(
        y_test, predictions, zero_division=0
    )
    recall = recall_score(
        y_test, predictions, zero_division=0
    )
    f1 = f1_score(
        y_test, predictions, zero_division=0
    )

    tn, fp, fn, tp = confusion_matrix(
        y_test, predictions, labels=[0, 1]
    ).ravel()

    false_positive_rate = fp / (fp + tn) if (fp + tn) else 0
    false_negative_rate = fn / (fn + tp) if (fn + tp) else 0

    print("\n" + "=" * 55)
    print(name.upper(), "EVALUATION")
    print("=" * 55)

    print("Accuracy:", round(accuracy, 4))
    print("Precision:", round(precision, 4))
    print("Recall:", round(recall, 4))
    print("F1-score:", round(f1, 4))
    print("False Positive Rate:", round(false_positive_rate, 4))
    print("False Negative Rate:", round(false_negative_rate, 4))

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions, labels=[0, 1]))

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            target_names=["Normal", "Attack"],
            zero_division=0
        )
    )

    # Save individual prediction report
    pd.DataFrame({
        "actual": y_test.to_numpy(),
        "predicted": predictions
    }).to_csv(
        REPORT_DIR / f"{name.lower().replace(' ', '_')}_predictions.csv",
        index=False
    )

    return {
        "Model": name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1_Score": f1,
        "False_Positive_Rate": false_positive_rate,
        "False_Negative_Rate": false_negative_rate,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "TP": tp
    }


def main():

    X_train, y_train, X_test, y_test = load_data()

    models = {
        "Logistic Regression": LogisticRegression(
            max_iter=500,
            solver="liblinear",
            random_state=42
        ),

        "Decision Tree": DecisionTreeClassifier(
            max_depth=20,
            min_samples_leaf=2,
            random_state=42
        ),

        "Random Forest": RandomForestClassifier(
            n_estimators=100,
            max_features="sqrt",
            n_jobs=2,
            random_state=42
        )
    }

    results = []
    fitted_models = {}

    for name, classifier in models.items():

        print("\nTraining:", name)

        preprocessor = build_preprocessor()

        pipeline = Pipeline([
            ("preprocessor", preprocessor),
            ("classifier", classifier)
        ])

        start_time = time.time()

        pipeline.fit(X_train, y_train)

        training_time = time.time() - start_time

        print("Training time:", round(training_time, 2), "seconds")

        result = evaluate_model(
            name, pipeline, X_test, y_test
        )

        result["Training_Time_Seconds"] = training_time

        results.append(result)
        fitted_models[name] = pipeline

        safe_name = name.lower().replace(" ", "_")

        joblib.dump(
            pipeline,
            MODEL_DIR / f"{safe_name}.joblib"
        )

    # --------------------------------------------------
    # MODEL COMPARISON
    # --------------------------------------------------

    comparison = pd.DataFrame(results)

    comparison = comparison.sort_values(
        by="F1_Score",
        ascending=False
    )

    comparison.to_csv(
        REPORT_DIR / "model_comparison.csv",
        index=False
    )

    print("\n" + "=" * 65)
    print("FINAL MODEL COMPARISON")
    print("=" * 65)

    print(comparison.to_string(index=False))

    # Select based on attack-class F1-score.
    best_model_name = comparison.iloc[0]["Model"]

    joblib.dump(
        fitted_models[best_model_name],
        MODEL_DIR / "best_intrusion_detection_model.joblib"
    )

    print("\nSelected model:", best_model_name)
    print("Selection metric: Attack-class F1-score")
    print("\nAll models and reports saved successfully.")


if __name__ == "__main__":
    main()