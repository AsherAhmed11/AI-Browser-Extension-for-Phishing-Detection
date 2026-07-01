"""
Dataset Downloader for UCI Phishing Websites Dataset (ID: 327)
Uses ucimlrepo package to fetch the dataset programmatically.
Saves the combined features + target to data/raw/phishing_dataset.csv for caching.
"""

import os
import sys
import pandas as pd

# Resolve paths relative to project root
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
RAW_DATA_DIR = os.path.join(SCRIPT_DIR, "raw")
DATASET_PATH = os.path.join(RAW_DATA_DIR, "phishing_dataset.csv")


def download_dataset(force=False):
    """
    Download the UCI Phishing Websites dataset using ucimlrepo.
    Caches the result to CSV so it isn't re-fetched on every run.

    Args:
        force (bool): If True, re-download even if cached file exists.

    Returns:
        pd.DataFrame: The full dataset (features + target).
    """
    # Check if cached version exists
    if os.path.exists(DATASET_PATH) and not force:
        print(f"[INFO] Cached dataset found at: {DATASET_PATH}")
        print("[INFO] Loading from cache... (use force=True to re-download)")
        df = pd.read_csv(DATASET_PATH)
        print(f"[INFO] Loaded {len(df)} samples with {len(df.columns)} columns.")
        return df

    # Create directory if needed
    os.makedirs(RAW_DATA_DIR, exist_ok=True)

    print("[INFO] Downloading UCI Phishing Websites Dataset (ID: 327)...")
    print("[INFO] This may take a moment on first run...")

    try:
        from ucimlrepo import fetch_ucirepo

        # Fetch the dataset
        phishing = fetch_ucirepo(id=327)
        X = phishing.data.features
        y = phishing.data.targets

        print(f"[INFO] Downloaded {len(X)} samples with {X.shape[1]} features.")

        # Combine features and target into a single DataFrame
        df = pd.concat([X, y], axis=1)

        # Ensure the target column is named 'Result'
        # The UCI dataset uses 'Result' as the target: 1 = legitimate, -1 = phishing
        target_col = y.columns[0] if len(y.columns) > 0 else "Result"
        print(f"[INFO] Target column: '{target_col}'")
        print(f"[INFO] Target value distribution:\n{df[target_col].value_counts()}")

        # Save to CSV
        df.to_csv(DATASET_PATH, index=False)
        print(f"[INFO] Dataset saved to: {DATASET_PATH}")

        return df

    except ImportError:
        print("[ERROR] 'ucimlrepo' package not installed.")
        print("[ERROR] Install it with: pip install ucimlrepo")
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] Failed to download dataset: {e}")
        print("[INFO] Trying alternative download method...")
        return _fallback_download()


def _fallback_download():
    """
    Fallback download method using requests if ucimlrepo fails.
    Downloads from the UCI ML Repository directly.
    """
    try:
        import requests

        url = "https://archive.ics.uci.edu/ml/machine-learning-databases/00327/Training%20Dataset.arff"
        print(f"[INFO] Attempting direct download from: {url}")

        response = requests.get(url, timeout=30)
        response.raise_for_status()

        # Parse ARFF format manually
        lines = response.text.split("\n")
        data_start = False
        data_rows = []
        attribute_names = []

        for line in lines:
            line = line.strip()
            if line.upper() == "@DATA":
                data_start = True
                continue
            if line.startswith("@ATTRIBUTE") or line.startswith("@attribute"):
                parts = line.split()
                if len(parts) >= 2:
                    attribute_names.append(parts[1])
                continue
            if data_start and line and not line.startswith("%"):
                values = line.split(",")
                if len(values) == len(attribute_names):
                    data_rows.append([int(v) for v in values])

        df = pd.DataFrame(data_rows, columns=attribute_names)
        os.makedirs(RAW_DATA_DIR, exist_ok=True)
        df.to_csv(DATASET_PATH, index=False)
        print(f"[INFO] Fallback download successful. Saved {len(df)} samples.")
        return df

    except Exception as e:
        print(f"[ERROR] Fallback download also failed: {e}")
        print("\n[MANUAL INSTRUCTIONS]")
        print("1. Visit: https://archive.ics.uci.edu/dataset/327/phishing+websites")
        print("2. Download the dataset manually")
        print(f"3. Save it as: {DATASET_PATH}")
        sys.exit(1)


if __name__ == "__main__":
    force = "--force" in sys.argv
    df = download_dataset(force=force)
    print(f"\n[SUCCESS] Dataset ready: {df.shape[0]} rows, {df.shape[1]} columns")
    print(f"[INFO] Columns: {list(df.columns)}")
