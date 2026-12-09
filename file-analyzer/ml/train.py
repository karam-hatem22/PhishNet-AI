import pandas as pd  # type: ignore
import numpy as np  # type: ignore
import re
import math
import struct
import os
import warnings
warnings.filterwarnings('ignore')

from sklearn.ensemble import RandomForestClassifier  # type: ignore
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import accuracy_score, classification_report  # type: ignore
import joblib


FEATURE_NAMES = [
    'file_size',
    'entropy',
    'printable_ratio',
    'null_ratio',
    'high_byte_ratio',
    'has_mz_header',
    'has_elf_header',
    'extension_risk',
    'url_count',
    'ip_count',
    'suspicious_strings',
    'longest_run',
    'unique_bytes',
    'byte_std',
]

SUSPICIOUS_STRINGS = [
    b'CreateRemoteThread', b'VirtualAlloc', b'WriteProcessMemory',
    b'RegSetValue', b'ShellExecute', b'WScript', b'powershell',
    b'cmd.exe', b'base64', b'socket', b'connect', b'download',
    b'RunPE', b'inject', b'keylog', b'ransomware', b'encrypt',
    b'bitcoin', b'payload', b'shellcode',
]

HIGH_RISK_EXTENSIONS = {'.exe', '.dll', '.bat', '.cmd', '.vbs', '.ps1',
                        '.scr', '.com', '.msi', '.jar', '.hta'}
MEDIUM_RISK_EXTENSIONS = {'.zip', '.rar', '.7z', '.js', '.py',
                          '.php', '.doc', '.docm', '.xlsm', '.pptm'}


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    prob = freq[freq > 0] / len(data)
    return float(-np.sum(prob * np.log2(prob)))


def extract_features_from_bytes(data: bytes, filename: str = '') -> dict:
    """Extract ML features from raw file bytes."""
    size = len(data)
    features = {}

    features['file_size'] = size
    features['entropy'] = round(_shannon_entropy(data), 4)  # type: ignore

    if size == 0:
        return {n: 0 for n in FEATURE_NAMES}

    arr = np.frombuffer(data, dtype=np.uint8)
    printable = np.sum((arr >= 32) & (arr <= 126))
    features['printable_ratio'] = round(float(printable) / size, 4)  # type: ignore
    features['null_ratio']      = round(float(np.sum(arr == 0)) / size, 4)
    features['high_byte_ratio'] = round(float(np.sum(arr > 127)) / size, 4)  # type: ignore

    features['has_mz_header']  = 1 if data[:2] == b'MZ' else 0  # type: ignore
    features['has_elf_header'] = 1 if data[:4] == b'\x7fELF' else 0

    ext = os.path.splitext(filename)[1].lower()
    if ext in HIGH_RISK_EXTENSIONS:
        features['extension_risk'] = 2
    elif ext in MEDIUM_RISK_EXTENSIONS:
        features['extension_risk'] = 1
    else:
        features['extension_risk'] = 0

    text = data[:200_000]    # type: ignore
    features['url_count'] = len(re.findall(rb'https?://', text, re.IGNORECASE))
    features['ip_count']  = len(re.findall(rb'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', text))
    features['suspicious_strings'] = sum(1 for s in SUSPICIOUS_STRINGS if s.lower() in text.lower())

    
    run = cur = 1
    for i in range(1, min(len(arr), 50_000)):
        if arr[i] == arr[i - 1]:
            cur += 1
            run = max(run, cur)
        else:
            cur = 1
    features['longest_run'] = run

    features['unique_bytes'] = int(np.sum(np.bincount(arr, minlength=256) > 0))
    features['byte_std']     = round(float(np.std(arr)), 4)  # type: ignore

    return {n: features[n] for n in FEATURE_NAMES}


def extract_features_from_path(filepath: str) -> dict:
    try:
        with open(filepath, 'rb') as f:
            data = f.read()
        return extract_features_from_bytes(data, os.path.basename(filepath))
    except Exception:
        return {n: 0 for n in FEATURE_NAMES}


def _map_pe_csv_to_features(df):
    """Map PE-header CSV columns (Malware-Benign.csv) to our byte-level FEATURE_NAMES.

    The CSV contains PE header fields like SizeOfImage, SectionMaxEntropy,
    SuspiciousImportFunctions, etc.  We derive approximate equivalents of
    the 14 byte-level features that predict.py extracts from raw file bytes
    so that the model trains on the *same* feature space used at inference.
    """
    mapped = pd.DataFrame()

    
    if 'SizeOfImage' in df.columns:
        mapped['file_size'] = df['SizeOfImage'].fillna(0).astype(float)
    else:
        mapped['file_size'] = 0


    if 'SectionMaxEntropy' in df.columns:
        mapped['entropy'] = df['SectionMaxEntropy'].fillna(0).astype(float)
    else:
        mapped['entropy'] = 0

   
    mapped['printable_ratio'] = np.clip(1.0 - mapped['entropy'] / 8.0, 0, 1).round(4)

    
    if 'SectionMinRawsize' in df.columns and 'SizeOfImage' in df.columns:
        safe_size = df['SizeOfImage'].replace(0, 1).astype(float)
        mapped['null_ratio'] = np.clip(
            df['SectionMinRawsize'].fillna(0).astype(float) / safe_size, 0, 1
        ).round(4)
    else:
        mapped['null_ratio'] = 0.0

    
    if 'SizeOfUninitializedData' in df.columns and 'SizeOfImage' in df.columns:
        safe_size = df['SizeOfImage'].replace(0, 1).astype(float)
        mapped['high_byte_ratio'] = np.clip(
            df['SizeOfUninitializedData'].fillna(0).astype(float) / safe_size, 0, 1
        ).round(4)
    else:
        mapped['high_byte_ratio'] = 0.0

    
    if 'e_magic' in df.columns:
        mapped['has_mz_header'] = (df['e_magic'] == 23117).astype(int)  # type: ignore
    else:
        mapped['has_mz_header'] = 1  

    
    mapped['has_elf_header'] = 0

    
    mapped['extension_risk'] = 2

    
    if 'DirectoryEntryImport' in df.columns:
        mapped['url_count'] = (df['DirectoryEntryImport'].fillna(0).astype(float) / 100).round(0).astype(int)
    else:
        mapped['url_count'] = 0

    
    mapped['ip_count'] = 0

   
    if 'SuspiciousImportFunctions' in df.columns:
        mapped['suspicious_strings'] = df['SuspiciousImportFunctions'].fillna(0).astype(int)
    else:
        mapped['suspicious_strings'] = 0

   
    if 'SectionMaxRawsize' in df.columns:
        mapped['longest_run'] = (df['SectionMaxRawsize'].fillna(0).astype(float) / 1000).round(0).astype(int)
    else:
        mapped['longest_run'] = 1

   
    if 'NumberOfSections' in df.columns:
        mapped['unique_bytes'] = np.clip(
            df['NumberOfSections'].fillna(1).astype(int) * 32, 1, 256
        )
    else:
        mapped['unique_bytes'] = 128

    
    if 'SectionMaxEntropy' in df.columns:
        mapped['byte_std'] = (df['SectionMaxEntropy'].fillna(0).astype(float) * 10).round(4)
    else:
        mapped['byte_std'] = 40.0

    return mapped[FEATURE_NAMES]


def train_model():
    current_dir  = os.path.dirname(os.path.abspath(__file__))
    dataset_path = os.path.join(current_dir, 'Malware-Benign.csv')
    model_path   = os.path.join(current_dir, 'model.pkl')

    if not os.path.exists(dataset_path):
        print(f"Error: Dataset not found at {dataset_path}")
        print("Please place 'Malware-Benign.csv' in the ml/ folder.")
        return

    print("Loading dataset...")
    df = pd.read_csv(dataset_path)
    print(f"Columns found: {list(df.columns)}")

   
    label_col = None
    for candidate in ['label', 'Label', 'class', 'Class', 'is_malware',
                       'malware', 'Malware', 'target', 'Target',
                       'classification', 'Classification', 'Category', 'category']:
        if candidate in df.columns:
            label_col = candidate
            break

    if label_col is None:
        print("Error: Could not find a label column.")
        print("Expected one of: label, Label, class, is_malware, malware, target")
        return

    print(f"Using label column: '{label_col}'")

   
    unique_labels = df[label_col].unique()
    print(f"Unique label values: {unique_labels}")

    label_map = {}
    for v in unique_labels:
        sv = str(v).strip().lower()
        if sv in ('1', 'malware', 'malicious', 'bad', 'true', 'yes'):
            label_map[v] = 1
        else:
            label_map[v] = 0

    df['is_malware'] = df[label_col].map(label_map)
    df = df.dropna(subset=['is_malware'])
    df['is_malware'] = df['is_malware'].astype(int)

    print(f"Label distribution:\n{df['is_malware'].value_counts()}")

    available_features = [f for f in FEATURE_NAMES if f in df.columns]

    if len(available_features) >= 5:
        
        print(f"\nUsing {len(available_features)} pre-extracted feature columns from CSV.")
        for f in FEATURE_NAMES:
            if f not in df.columns:
                df[f] = 0
        X = df[FEATURE_NAMES].fillna(0)

    elif 'file_path' in df.columns or 'filepath' in df.columns or 'FilePath' in df.columns:
        path_col = next(c for c in ['file_path','filepath','FilePath'] if c in df.columns)
        print(f"\nExtracting features from file paths in column '{path_col}' ...")
        SAMPLE = 20000
        if len(df) > SAMPLE:
            df = df.groupby('is_malware', group_keys=False).apply(
                lambda x: x.sample(min(len(x), SAMPLE // 2), random_state=42))
        features_list = [extract_features_from_path(p) for p in df[path_col]]
        X = pd.DataFrame(features_list)[FEATURE_NAMES]

    elif 'e_magic' in df.columns or 'SizeOfImage' in df.columns:
       
        print("\nDetected PE-header CSV. Mapping columns to byte-level FEATURE_NAMES...")
        X = _map_pe_csv_to_features(df)
        print(f"Mapped {len(FEATURE_NAMES)} features successfully.")

    else:
        print("\nNo pre-extracted features or file_path column found.")
        print("Will use numeric columns available in the CSV as features.")
        numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        drop_cols = ['hash', 'Hash', 'Hash_md5_Name', 'md5', 'sha256', 'sha1',
                     'filename', 'name', label_col, 'is_malware']
        drop_cols = [c for c in drop_cols if c in df.columns]
        numeric_cols = [c for c in numeric_cols if c not in drop_cols]
        if not numeric_cols:
            print("Error: No usable feature columns found in CSV.")
            return
        print(f"Using {len(numeric_cols)} numeric columns: {numeric_cols}")
        X = df[numeric_cols].fillna(0)

    y = df['is_malware'].reset_index(drop=True)
    X = X.reset_index(drop=True)

   
    SAMPLE_PER_CLASS = 30000
    combined = pd.concat([X, y.rename('target')], axis=1)
    combined = combined.groupby('target', group_keys=False).apply(
        lambda g: g.sample(min(len(g), SAMPLE_PER_CLASS), random_state=42))
    X = combined.drop(columns='target')
    y = combined['target']

    print(f"\nSampled {len(y)} rows (up to {SAMPLE_PER_CLASS} per class)")

    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y)

    
    print(f"Training RandomForest on {len(X_train)} samples...")
    model = RandomForestClassifier(
        n_estimators=300,
        max_depth=15,
        min_samples_split=10,
        min_samples_leaf=5,
        max_features='sqrt',
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    
    y_pred   = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"\n{'='*50}")
    print(f"  Test Accuracy: {accuracy * 100:.2f}%")
    print(f"{'='*50}")
    print(classification_report(y_test, y_pred, target_names=['Benign', 'Malware']))

   
    print("Running 5-fold cross-validation...")
    cv_scores = cross_val_score(model, X, y, cv=5, scoring='accuracy')
    print(f"  CV Accuracy: {cv_scores.mean() * 100:.2f}% (±{cv_scores.std() * 100:.2f}%)")
    print(f"  Fold scores: {[f'{s*100:.1f}%' for s in cv_scores]}")

 
    joblib.dump(model, model_path)
   
    joblib.dump(FEATURE_NAMES, os.path.join(current_dir, 'feature_names.pkl'))
    print(f"\nModel saved to {model_path} [OK]")
    print(f"Feature names saved: {FEATURE_NAMES}")


if __name__ == '__main__':
    train_model()
