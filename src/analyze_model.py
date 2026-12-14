
from pathlib import Path
import joblib
import pandas as pd
import matplotlib.pyplot as plt

MODEL_FILE = Path(
    "models/optimized/best_optimized_model.joblib"
)

OUTPUT_DIR = Path("reports/optimization")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def main():

    print("=" * 60)
    print("MODEL FEATURE IMPORTANCE ANALYSIS")
    print("=" * 60)

    if not MODEL_FILE.exists():
        raise FileNotFoundError(MODEL_FILE)

    model = joblib.load(MODEL_FILE)

    # Retrieve fitted preprocessing and classifier.
    preprocessor = model.named_steps["preprocessor"]
    classifier = model.named_steps["classifier"]

    # Retrieve names after categorical encoding.
    feature_names = preprocessor.get_feature_names_out()

    importances = classifier.feature_importances_

    if len(feature_names) != len(importances):
        raise ValueError("Feature importance dimensions do not match.")

    importance_df = pd.DataFrame({
        "Feature": feature_names,
        "Importance": importances
    })

    importance_df = importance_df.sort_values(
        by="Importance",
        ascending=False
    )

    importance_df.to_csv(
        OUTPUT_DIR / "feature_importance.csv",
        index=False
    )

    top_features = importance_df.head(20).copy()

    print("\nTOP 20 IMPORTANT FEATURES")
    print(top_features.to_string(index=False))

    # Plot top 20 features.
    plt.figure(figsize=(12, 8))

    plt.barh(
        top_features["Feature"].iloc[::-1],
        top_features["Importance"].iloc[::-1]
    )

    plt.title("Top 20 Network Intrusion Detection Features")
    plt.xlabel("Feature Importance")
    plt.ylabel("Network Feature")
    plt.tight_layout()

    plt.savefig(
        OUTPUT_DIR / "feature_importance.png",
        dpi=300
    )

    plt.close()

    print("\nFeature importance analysis completed.")
    print("CSV saved:", OUTPUT_DIR / "feature_importance.csv")
    print("Chart saved:", OUTPUT_DIR / "feature_importance.png")


if __name__ == "__main__":
    main()