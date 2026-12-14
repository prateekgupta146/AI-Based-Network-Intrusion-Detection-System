
from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

# Paths
DATA_DIR = Path("dataset/processed")
REPORT_DIR = Path("reports/eda")
REPORT_DIR.mkdir(parents=True, exist_ok=True)

TRAIN_FILE = DATA_DIR / "train_binary.csv"
TEST_FILE = DATA_DIR / "test_binary.csv"

# Dataset feature definitions
CATEGORICAL_FEATURES = [
    "protocol_type",
    "service",
    "flag"
]

def main():

    print("=" * 60)
    print("NETWORK INTRUSION DATASET - EDA")
    print("=" * 60)

    # Load processed datasets
    train = pd.read_csv(TRAIN_FILE)
    test = pd.read_csv(TEST_FILE)

    print("\nTRAINING DATA:", train.shape)
    print("TESTING DATA:", test.shape)

    # 1. Binary class distribution
    print("\n1. BINARY CLASS DISTRIBUTION")

    class_counts = train["target"].map({
        0: "Normal",
        1: "Attack"
    }).value_counts()

    print(class_counts)

    class_percentages = (
        class_counts / class_counts.sum() * 100
    ).round(2)

    print("\nClass percentages:")
    print(class_percentages)

    class_counts.to_csv(REPORT_DIR / "class_distribution.csv")

    plt.figure(figsize=(8, 5))
    class_counts.plot(kind="bar")
    plt.title("Normal vs Attack Traffic")
    plt.xlabel("Traffic Category")
    plt.ylabel("Number of Records")
    plt.xticks(rotation=0)
    plt.tight_layout()
    plt.savefig(REPORT_DIR / "01_class_distribution.png")
    plt.close()

    # 2. Attack category distribution in training data
    print("\n2. TOP ATTACK CATEGORIES")

    attack_counts = (
        train.loc[train["target"] == 1, "attack_type"]
        .value_counts()
    )

    print(attack_counts.head(15))

    attack_counts.to_csv(REPORT_DIR / "attack_distribution.csv")

    plt.figure(figsize=(12, 7))
    attack_counts.head(15).sort_values().plot(kind="barh")
    plt.title("Top 15 Attack Categories")
    plt.xlabel("Number of Records")
    plt.ylabel("Attack Type")
    plt.tight_layout()
    plt.savefig(REPORT_DIR / "02_attack_distribution.png")
    plt.close()

    # 3. Protocol distribution
    print("\n3. PROTOCOL DISTRIBUTION")

    protocol_counts = train["protocol_type"].value_counts()
    print(protocol_counts)

    plt.figure(figsize=(7, 5))
    protocol_counts.plot(kind="bar")
    plt.title("Network Protocol Distribution")
    plt.xlabel("Protocol")
    plt.ylabel("Number of Records")
    plt.tight_layout()
    plt.savefig(REPORT_DIR / "03_protocol_distribution.png")
    plt.close()

    # 4. Top network services
    print("\n4. TOP 15 NETWORK SERVICES")

    service_counts = train["service"].value_counts().head(15)
    print(service_counts)

    plt.figure(figsize=(11, 6))
    service_counts.sort_values().plot(kind="barh")
    plt.title("Top 15 Network Services")
    plt.xlabel("Number of Records")
    plt.tight_layout()
    plt.savefig(REPORT_DIR / "04_service_distribution.png")
    plt.close()

    # 5. Numerical feature statistics
    print("\n5. NUMERICAL FEATURE ANALYSIS")

    numeric_features = train.select_dtypes(
        include=["number"]
    ).drop(columns=["target"], errors="ignore")

    numeric_summary = numeric_features.describe().T
    numeric_summary.to_csv(REPORT_DIR / "numeric_summary.csv")

    print(numeric_summary.head(15))

    # 6. Feature correlation
    print("\n6. FEATURE CORRELATION")

    correlation = numeric_features.corr()

    correlation.to_csv(REPORT_DIR / "feature_correlation.csv")

    # Select 15 numeric features with highest variance
    selected_features = (
        numeric_features.var()
        .sort_values(ascending=False)
        .head(15)
        .index
    )

    plt.figure(figsize=(14, 10))

    sns.heatmap(
        numeric_features[selected_features].corr(),
        cmap="coolwarm",
        center=0,
        linewidths=0.3
    )

    plt.title("Correlation Heatmap - Selected Numeric Features")
    plt.tight_layout()
    plt.savefig(REPORT_DIR / "05_correlation_heatmap.png")
    plt.close()

    # 7. Class imbalance ratio
    normal_count = int((train["target"] == 0).sum())
    attack_count = int((train["target"] == 1).sum())

    imbalance_ratio = attack_count / normal_count

    print("\n7. CLASS IMBALANCE")
    print("Normal records:", normal_count)
    print("Attack records:", attack_count)
    print("Attack-to-normal ratio:", round(imbalance_ratio, 3))

    # 8. Testing dataset class distribution
    print("\n8. TEST DATASET DISTRIBUTION")

    print(
        test["target"].map({
            0: "Normal",
            1: "Attack"
        }).value_counts()
    )

    print("\n" + "=" * 60)
    print("EDA ANALYSIS COMPLETED")
    print("Reports saved inside:", REPORT_DIR)
    print("=" * 60)


if __name__ == "__main__":
    main()