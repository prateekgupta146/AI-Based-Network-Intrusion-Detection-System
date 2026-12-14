
from pathlib import Path
import pandas as pd

SOURCE_FILE = Path("dataset/processed/test_binary.csv")
OUTPUT_DIR = Path("sample_data")
OUTPUT_FILE = OUTPUT_DIR / "sample_network_traffic.csv"

def main():
    if not SOURCE_FILE.exists():
        raise FileNotFoundError(f"Dataset not found: {SOURCE_FILE}")

    df = pd.read_csv(SOURCE_FILE)

    # Remove ground-truth labels before model inference.
    excluded_columns = ["target", "attack_type", "label", "difficulty"]
    features = df.drop(
        columns=[c for c in excluded_columns if c in df.columns]
    )

    if features.shape[1] != 41:
        raise ValueError(
            f"Expected 41 network features, found {features.shape[1]}"
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    features.to_csv(OUTPUT_FILE, index=False)

    print("=" * 55)
    print("SAMPLE NETWORK TRAFFIC CREATED")
    print("=" * 55)
    print("Records:", len(features))
    print("Features:", len(features.columns))
    print("Output:", OUTPUT_FILE)
    print("\nGround-truth labels excluded successfully.")

if __name__ == "__main__":
    main()