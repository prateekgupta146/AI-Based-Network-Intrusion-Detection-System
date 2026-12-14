
from pathlib import Path
import pandas as pd

DATA_DIR = Path("dataset/raw")

TRAIN_FILE = DATA_DIR / "KDDTrain+.txt"
TEST_FILE = DATA_DIR / "KDDTest+.txt"

COLUMNS = [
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
    "dst_host_srv_rerror_rate", "label", "difficulty"
]


def inspect_file(file_path, dataset_name):

    print("\n" + "=" * 60)
    print(f"INSPECTING {dataset_name}")
    print("=" * 60)

    if not file_path.exists():
        print(f"ERROR: File not found: {file_path}")
        return

    print(f"File size: {file_path.stat().st_size / (1024 * 1024):.2f} MB")

    df = pd.read_csv(
        file_path,
        sep="\t",
        header=None,
        names=COLUMNS,
        low_memory=False
    )

    print(f"\nDataset shape: {df.shape}")

    if df.shape[1] != 43:
        print("ERROR: Expected 43 columns. Check the file delimiter.")
        return

    print("\nFirst 5 records:")
    print(df.head().to_string())

    print("\nColumn data types:")
    print(df.dtypes.value_counts())

    print("\nMissing values:", df.isnull().sum().sum())

    print("\nDuplicate records:", df.duplicated().sum())

    print("\nTraffic label distribution:")
    print(df["label"].value_counts())

    print("\nDifficulty distribution:")
    print(df["difficulty"].value_counts().sort_index())

    print("\nDataset inspection completed successfully.")


if __name__ == "__main__":
    inspect_file(TRAIN_FILE, "TRAINING DATASET")
    inspect_file(TEST_FILE, "TESTING DATASET")