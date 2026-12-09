
# %%
import pandas as pd
import re
import math
from urllib.parse import urlparse, parse_qs
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.base import BaseEstimator, TransformerMixin
import joblib
import os
from url_features import URLFeatureExtractor

# Robust path handling for both script and interactive (notebook) mode
try:
    current_dir = os.path.dirname(os.path.abspath(__file__))
except NameError:
    current_dir = os.getcwd()

# %% [markdown]
# ## 1. Data Exploration & Cleaning Functions

# %%
def explore_and_clean(df):
    print("DATA EXPLORATION")

    # 1. Shape
    print(f"\n Dataset Shape    : {df.shape[0]:,} rows, {df.shape[1]} columns")

    # 2. Nulls
    nulls = df.isnull().sum()
    print(f"\n Null Values:")
    print(nulls)

    # 3. Label Distribution
    print(f"\n Label Distribution:")
    counts = df['Label'].value_counts()
    percents = df['Label'].value_counts(normalize=True).mul(100).round(2)
    for label in counts.index:
        print(f"   {label:>4} : {counts[label]:>7,}  ({percents[label]}%)")

    # 4. URL Length stats
    df['url_length'] = df['URL'].apply(len)
    print(f"\n URL Length by Label:")
    stats = df.groupby('Label')['url_length'].agg(['mean', 'min', 'max']).round(1)
    print(stats)

    # CLEANING
    print("\nCLEANING :")
    original_size = len(df)

    # 5. Remove non-ASCII
    df['URL'] = df['URL'].apply(
        lambda u: str(u).encode('ascii', errors='ignore').decode('ascii').strip()
    )

    # 6. Remove short URLs
    df = df[df['URL'].str.len() > 5].reset_index(drop=True)
    print(f" Removed short URLs  : {original_size - len(df):,}")

    # 7. Duplicates
    before_dedup = len(df)
    df = df.drop_duplicates(subset='URL').reset_index(drop=True)
    print(f" Removed duplicates  : {before_dedup - len(df):,}")

    print(f" Final dataset size  : {len(df):,}")

    df = df.drop(columns=['url_length'])
    return df

# %% [markdown]
# ## 2. Load Dataset & Execute Cleaning

# %%
dataset_path = os.path.join(current_dir, 'phishing_site_urls.csv')

print("Loading dataset...")
df = pd.read_csv(dataset_path)

# Run exploration
df = explore_and_clean(df)

# %% [markdown]
# ## 3. Training & Evaluation Pipeline

# %%
def run_training(df):
    df = df.rename(columns={'URL': 'url'})
    df['label'] = df['Label'].map({'bad': 1, 'good': 0})
    df = df.dropna(subset=['url', 'label'])

    X = df['url']
    y = df['label']

    # Split: 80/20
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print(f"\n Train size : {len(X_train):,}")
    print(f" Test size  : {len(X_test):,}")

    pipeline = Pipeline([
        ('extractor', URLFeatureExtractor()),
        ('scaler', StandardScaler()),
        ('classifier', RandomForestClassifier(
            n_estimators=300, 
            max_depth=15,             # Reduced depth to prevent overfitting
            min_samples_leaf=5,
            class_weight='balanced',  # Automatically balance weights
            random_state=42, 
            n_jobs=-1
        ))
    ])

    print("\nExtracting features + Training (Random Forest)...")
    pipeline.fit(X_train, y_train)

    # Evaluate
    y_pred = pipeline.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    
    print(f"\n{'='*50}")
    print(f"   Model Accuracy : {acc * 100:.2f}%")
    print(f"{'='*50}")

    print("\n Detailed Report:")
    print(classification_report(y_test, y_pred, target_names=['Safe', 'Phishing']))

    print(" Confusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(f"  True  Safe     : {cm[0][0]:,}")
    print(f"  False Phishing : {cm[0][1]:,}")
    print(f"  False Safe     : {cm[1][0]:,}")
    print(f"  True  Phishing : {cm[1][1]:,}")

    # --- Feature Importance Analysis ---
    print("\n" + "="*50)
    print(f"{'TOP 10 INFLUENTIAL FEATURES':^50}")
    print("="*50)
    
    importances = pipeline.named_steps['classifier'].feature_importances_
    from url_features import FEATURE_NAMES
    
    # Check if FEATURE_NAMES matches importance length
    if len(FEATURE_NAMES) == len(importances):
        feat_importances = pd.Series(importances, index=FEATURE_NAMES)
        print(feat_importances.nlargest(10).to_string())
    else:
        print(f"Warning: FEATURE_NAMES length ({len(FEATURE_NAMES)}) does not match importances length ({len(importances)})")

    # Save artifact
    feature_pipeline = Pipeline([
        ('extractor', pipeline.named_steps['extractor']),
        ('scaler', pipeline.named_steps['scaler'])
    ])
    joblib.dump(pipeline.named_steps['classifier'], 'model.pkl')
    joblib.dump(feature_pipeline, 'features.pkl')
    print("\n Model saved!")

# Trigger training
run_training(df)