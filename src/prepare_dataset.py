
from pathlib import Path
import pandas as pd

RAW_DIR = Path("dataset/raw")
PROCESSED_DIR = Path("dataset/processed")
PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

TRAIN_FILE = RAW_DIR / "KDDTrain+.txt"
TEST_FILE = RAW_DIR / "KDDTest+.txt"

FEATURES = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment",
    "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count",
    "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate"
]

TRAIN_COLUMNS = FEATURES + ["label", "difficulty"]
TEST_COLUMNS = FEATURES + ["label"]


def load_and_prepare(file_path, columns, dataset_name):

    print(f"\nLoading {dataset_name}...")

    if not file_path.exists():
        raise FileNotFoundError(f"Missing file: {file_path}")

    df = pd.read_csv(
        file_path,
        sep="\t",
        header=None,
        names=columns,
        low_memory=False
    )

    if df.shape[1] != len(columns):
        raise ValueError(f"Unexpected column count in {dataset_name}")

    # Preserve original labels for investigation and auditing.
    df["attack_type"] = df["label"].astype(str).str.strip().str.lower()

    # Binary classification target.
    df["target"] = (df["attack_type"] != "normal").astype("int8")

    # Validate target values.
    if not set(df["target"].unique()).issubset({0, 1}):
        raise ValueError("Unexpected target values detected.")

    # Remove original label and difficulty metadata from model inputs.
    df.drop(columns=["label", "difficulty"], errors="ignore", inplace=True)

    # Ensure feature columns are numeric or categorical as expected.
    if df[FEATURES].isnull().any().any():
        raise ValueError("Missing feature values detected.")

    print(f"Records: {len(df)}")
    print(f"Features: {len(FEATURES)}")
    print("Class distribution:")
    print(df["target"].map({0: "Normal", 1: "Attack"}).value_counts())

    return df


def main():

    train = load_and_prepare(
        TRAIN_FILE, TRAIN_COLUMNS, "TRAINING DATA"
    )

    test = load_and_prepare(
        TEST_FILE, TEST_COLUMNS, "TESTING DATA"
    )

    # Confirm identical model feature sets.
    if list(train[FEATURES].columns) != list(test[FEATURES].columns):
        raise ValueError("Training and testing features do not match.")

    train.to_csv(
        PROCESSED_DIR / "train_binary.csv",
        index=False
    )

    test.to_csv(
        PROCESSED_DIR / "test_binary.csv",
        index=False
    )

    print("\n" + "=" * 55)
    print("PREPROCESSING COMPLETED SUCCESSFULLY")
    print("=" * 55)

    print(f"Training shape: {train.shape}")
    print(f"Testing shape: {test.shape}")

    print("\nSaved files:")
    print(PROCESSED_DIR / "train_binary.csv")
    print(PROCESSED_DIR / "test_binary.csv")


if __name__ == "__main__":
    main()