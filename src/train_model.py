"""
ML Model Training Pipeline for Phishing URL Detection

Trains and compares three classifiers:
  1. Random Forest Classifier (primary)
  2. Gradient Boosting Classifier (secondary)
  3. Logistic Regression (baseline)

Evaluates with: Accuracy, Precision, Recall, F1-Score, ROC-AUC
Saves the best model to models/phishing_model.pkl
Saves feature columns to models/feature_columns.json
Saves feature importance chart to reports/feature_importance.png
"""

import os
import sys
import json
import warnings
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")  # Non-interactive backend for saving plots
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    classification_report,
    confusion_matrix,
)
from sklearn.preprocessing import StandardScaler
from sklearn.impute import SimpleImputer
import joblib

warnings.filterwarnings("ignore")

# -- Paths --
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
RAW_DATA_PATH = os.path.join(DATA_DIR, "raw", "phishing_dataset.csv")
MODELS_DIR = os.path.join(PROJECT_ROOT, "models")
REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports")
MODEL_PATH = os.path.join(MODELS_DIR, "phishing_model.pkl")
FEATURE_COLS_PATH = os.path.join(MODELS_DIR, "feature_columns.json")
FEATURE_IMPORTANCE_PATH = os.path.join(REPORTS_DIR, "feature_importance.png")

# Add project root to path so we can import siblings
sys.path.insert(0, PROJECT_ROOT)


def load_dataset():
    """Load the phishing dataset, downloading if necessary."""
    if not os.path.exists(RAW_DATA_PATH):
        print("[INFO] Dataset not found. Downloading...")
        sys.path.insert(0, DATA_DIR)
        from download_data import download_dataset
        download_dataset()

    print(f"[INFO] Loading dataset from: {RAW_DATA_PATH}")
    df = pd.read_csv(RAW_DATA_PATH)
    print(f"[INFO] Dataset shape: {df.shape}")
    print(f"[INFO] Columns: {list(df.columns)}")
    return df


def preprocess_data(df):
    """
    Preprocess the dataset:
    - Apply batch_extract (which smartly detects pre-extracted features)
    - Separate features and target
    - Handle missing values with median imputation
    """
    from src.feature_extraction import batch_extract

    # Apply batch feature extraction
    print("\n[STEP 1] Feature Extraction / Detection")
    print("-" * 50)
    df = batch_extract(df)

    # Identify target column
    target_candidates = ["Result", "result", "Label", "label", "Class", "class", "target", "phishing"]
    target_col = None
    for candidate in target_candidates:
        if candidate in df.columns:
            target_col = candidate
            break

    if target_col is None:
        # Try the last column as target
        target_col = df.columns[-1]
        print(f"[WARNING] No standard target column found. Using last column: '{target_col}'")

    print(f"[INFO] Target column: '{target_col}'")

    # Separate features and target
    y = df[target_col].copy()
    X = df.drop(columns=[target_col])

    # Remove any non-numeric columns
    non_numeric = X.select_dtypes(exclude=[np.number]).columns.tolist()
    if non_numeric:
        print(f"[INFO] Dropping non-numeric columns: {non_numeric}")
        X = X.drop(columns=non_numeric)

    # Convert target to binary (0/1)
    # UCI dataset uses: -1 = phishing, 1 = legitimate
    # We want: 1 = phishing, 0 = legitimate
    unique_vals = sorted(y.unique())
    print(f"[INFO] Target unique values: {unique_vals}")

    if set(unique_vals).issubset({-1, 0, 1}):
        if -1 in unique_vals:
            # UCI format: -1 = phishing, 1 = legitimate -> convert to 1 = phishing, 0 = legitimate
            y = y.map({-1: 1, 1: 0, 0: 0})
            print("[INFO] Converted target: -1 (phishing) -> 1, 1 (legitimate) -> 0")
        # else already in 0/1 format
    else:
        # Try to binarize: assume lower value = legitimate, higher = phishing
        y = (y == unique_vals[-1]).astype(int)

    print(f"[INFO] Target distribution after conversion:")
    print(f"       Legitimate (0): {(y == 0).sum()}")
    print(f"       Phishing   (1): {(y == 1).sum()}")

    # Handle missing values
    print(f"\n[STEP 2] Handling Missing Values")
    print("-" * 50)
    missing = X.isnull().sum()
    missing_cols = missing[missing > 0]
    if len(missing_cols) > 0:
        print(f"[INFO] Columns with missing values:\n{missing_cols}")
        imputer = SimpleImputer(strategy="median")
        X_imputed = pd.DataFrame(imputer.fit_transform(X), columns=X.columns, index=X.index)
        X = X_imputed
        print("[INFO] Missing values imputed with median.")
    else:
        print("[INFO] No missing values found.")

    feature_columns = list(X.columns)
    print(f"\n[INFO] Final feature count: {len(feature_columns)}")

    return X, y, feature_columns


def train_and_evaluate(X_train, X_test, y_train, y_test, feature_columns):
    """
    Train three models, evaluate each, and return the best one.
    """
    print("\n" + "=" * 70)
    print("MODEL TRAINING & EVALUATION")
    print("=" * 70)

    # Define models
    models = {
        "Random Forest": RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1,
        ),
        "Gradient Boosting": GradientBoostingClassifier(
            n_estimators=150,
            max_depth=5,
            learning_rate=0.1,
            min_samples_split=5,
            random_state=42,
        ),
        "Logistic Regression": LogisticRegression(
            max_iter=1000,
            random_state=42,
            C=1.0,
        ),
    }

    results = {}
    trained_models = {}

    # Scale features for Logistic Regression
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    for name, model in models.items():
        print(f"\n{'-' * 60}")
        print(f"Training: {name}")
        print(f"{'-' * 60}")

        # Use scaled data for Logistic Regression
        if name == "Logistic Regression":
            model.fit(X_train_scaled, y_train)
            y_pred = model.predict(X_test_scaled)
            y_prob = model.predict_proba(X_test_scaled)[:, 1]
        else:
            model.fit(X_train, y_train)
            y_pred = model.predict(X_test)
            y_prob = model.predict_proba(X_test)[:, 1]

        # Calculate metrics
        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, zero_division=0)
        rec = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)
        roc = roc_auc_score(y_test, y_prob)

        results[name] = {
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1_score": f1,
            "roc_auc": roc,
        }
        trained_models[name] = model

        # Print results
        print(f"\n  Accuracy:  {acc:.4f}")
        print(f"  Precision: {prec:.4f}")
        print(f"  Recall:    {rec:.4f}")
        print(f"  F1-Score:  {f1:.4f}")
        print(f"  ROC-AUC:   {roc:.4f}")

        # Classification report
        print(f"\n  Classification Report:")
        report = classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"])
        print(report)

        # Confusion matrix
        cm = confusion_matrix(y_test, y_pred)
        print(f"  Confusion Matrix:")
        print(f"    TN={cm[0][0]:5d}  FP={cm[0][1]:5d}")
        print(f"    FN={cm[1][0]:5d}  TP={cm[1][1]:5d}")

    # -- Compare & select best model --
    print("\n" + "=" * 70)
    print("MODEL COMPARISON SUMMARY")
    print("=" * 70)

    comparison_df = pd.DataFrame(results).T
    comparison_df = comparison_df.round(4)
    print(f"\n{comparison_df.to_string()}")

    # Select best by F1 score
    best_name = max(results, key=lambda k: results[k]["f1_score"])
    best_model = trained_models[best_name]
    best_f1 = results[best_name]["f1_score"]

    print(f"\n{'*' * 50}")
    print(f"  BEST MODEL: {best_name} (F1 = {best_f1:.4f})")
    print(f"{'*' * 50}")

    return best_model, best_name, trained_models, results


def save_model(model, feature_columns, model_name):
    """Save the best model and feature columns."""
    os.makedirs(MODELS_DIR, exist_ok=True)

    # Save model
    joblib.dump(model, MODEL_PATH)
    print(f"\n[SAVED] Model saved to: {MODEL_PATH}")

    # Save feature columns
    with open(FEATURE_COLS_PATH, "w") as f:
        json.dump(feature_columns, f, indent=2)
    print(f"[SAVED] Feature columns saved to: {FEATURE_COLS_PATH}")

    # Save model metadata
    metadata = {
        "model_name": model_name,
        "model_type": type(model).__name__,
        "n_features": len(feature_columns),
        "feature_columns": feature_columns,
    }
    meta_path = os.path.join(MODELS_DIR, "model_metadata.json")
    with open(meta_path, "w") as f:
        json.dump(metadata, f, indent=2)
    print(f"[SAVED] Model metadata saved to: {meta_path}")


def plot_feature_importance(model, feature_columns, model_name):
    """Plot and save feature importance chart."""
    os.makedirs(REPORTS_DIR, exist_ok=True)

    # Get feature importances
    if hasattr(model, "feature_importances_"):
        importances = model.feature_importances_
    elif hasattr(model, "coef_"):
        importances = np.abs(model.coef_[0])
    else:
        print("[WARNING] Model does not support feature importance. Skipping plot.")
        return

    # Sort by importance
    indices = np.argsort(importances)[::-1]
    sorted_features = [feature_columns[i] for i in indices]
    sorted_importances = importances[indices]

    # Create the plot
    fig, ax = plt.subplots(figsize=(12, max(6, len(feature_columns) * 0.3)))

    # Horizontal bar chart
    colors = plt.cm.viridis(np.linspace(0.3, 0.9, len(sorted_features)))
    bars = ax.barh(
        range(len(sorted_features)),
        sorted_importances,
        color=colors[::-1],
        edgecolor="white",
        linewidth=0.5,
    )

    # Styling
    ax.set_yticks(range(len(sorted_features)))
    ax.set_yticklabels(sorted_features, fontsize=9)
    ax.invert_yaxis()
    ax.set_xlabel("Feature Importance", fontsize=11)
    ax.set_title(f"Feature Importance - {model_name}", fontsize=14, fontweight="bold", pad=15)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    # Add value labels
    for i, (bar, val) in enumerate(zip(bars, sorted_importances)):
        ax.text(
            val + 0.001,
            bar.get_y() + bar.get_height() / 2,
            f"{val:.4f}",
            va="center",
            fontsize=8,
            color="#333",
        )

    plt.tight_layout()
    plt.savefig(FEATURE_IMPORTANCE_PATH, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"[SAVED] Feature importance chart: {FEATURE_IMPORTANCE_PATH}")


def main():
    """Main training pipeline."""
    print("=" * 70)
    print("  PHISHING URL DETECTION - MODEL TRAINING PIPELINE")
    print("=" * 70)

    # 1. Load dataset
    print("\n[STEP 0] Loading Dataset")
    print("-" * 50)
    df = load_dataset()

    # 2. Preprocess
    X, y, feature_columns = preprocess_data(df)

    # 3. Train/test split
    print(f"\n[STEP 3] Train/Test Split (80/20, stratified)")
    print("-" * 50)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"[INFO] Training samples: {len(X_train)}")
    print(f"[INFO] Testing samples:  {len(X_test)}")

    # 4. Train and evaluate
    best_model, best_name, all_models, results = train_and_evaluate(
        X_train, X_test, y_train, y_test, feature_columns
    )

    # 5. Save best model
    save_model(best_model, feature_columns, best_name)

    # 6. Plot feature importance
    plot_feature_importance(best_model, feature_columns, best_name)

    print("\n" + "=" * 70)
    print("  TRAINING COMPLETE!")
    print("=" * 70)
    print(f"\n  Best Model:       {best_name}")
    print(f"  Model File:       {MODEL_PATH}")
    print(f"  Feature Columns:  {FEATURE_COLS_PATH}")
    print(f"  Importance Chart: {FEATURE_IMPORTANCE_PATH}")
    print(f"\n  Next step: Run the API server with 'python api/app.py'")


if __name__ == "__main__":
    main()
