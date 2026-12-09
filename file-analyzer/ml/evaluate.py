import os, warnings
import numpy as np  # type: ignore
import pandas as pd  # type: ignore
from sklearn.model_selection import train_test_split  # type: ignore
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
warnings.filterwarnings('ignore')
import joblib   # type: ignore

from train import FEATURE_NAMES, extract_features_from_path, _map_pe_csv_to_features  # type: ignore

current_dir  = os.path.dirname(os.path.abspath(__file__))
model_path   = os.path.join(current_dir, 'model.pkl')
feat_path    = os.path.join(current_dir, 'feature_names.pkl')
dataset_path = os.path.join(current_dir, 'Malware-Benign.csv')

print("Loading model ...")
model        = joblib.load(model_path)
feature_cols = joblib.load(feat_path) if os.path.exists(feat_path) else FEATURE_NAMES

print("Loading dataset ...")
df = pd.read_csv(dataset_path)

label_col = next((c for c in ['label','Label','class','Class','is_malware',
                               'malware','Malware','target','Target',
                               'classification','Classification','category','Category']
                  if c in df.columns), None)

label_map = {}
for v in df[label_col].unique():
    sv = str(v).strip().lower()
    label_map[v] = 1 if sv in ('1','malware','malicious','bad','true','yes') else 0

df['is_malware'] = df[label_col].map(label_map).astype(int)


available = [f for f in feature_cols if f in df.columns]
if len(available) >= 5:
    for f in feature_cols:
        if f not in df.columns:
            df[f] = 0
    X = df[feature_cols].fillna(0)
elif 'e_magic' in df.columns or 'SizeOfImage' in df.columns:
    print("Detected PE-header CSV. Mapping columns to FEATURE_NAMES...")
    X = _map_pe_csv_to_features(df)
else:
    drop_cols = ['hash', 'Hash', 'md5', 'sha256', 'sha1', 'filename', 'name',
                 label_col, 'is_malware']
    drop_cols = [c for c in drop_cols if c in df.columns]
    numeric = df.select_dtypes(include=[np.number]).columns.tolist()
    numeric = [c for c in numeric if c not in drop_cols]
    X = df[numeric].fillna(0)

y = df['is_malware'].reset_index(drop=True)
X = X.reset_index(drop=True)

SAMPLE = 30000
combined = pd.concat([X, y.rename('t')], axis=1)
combined = combined.groupby('t', group_keys=False).apply(
    lambda g: g.sample(min(len(g), SAMPLE), random_state=42))
X = combined.drop(columns='t')
y = combined['t']

_, X_test, _, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

print(f"\nEvaluating on {len(X_test)} test samples ...")
y_pred = model.predict(X_test)
acc    = accuracy_score(y_test, y_pred)

print(f"\n{'='*50}")
print(f"   Model Accuracy : {acc * 100:.2f}%")
print(f"{'='*50}")
print(classification_report(y_test, y_pred, target_names=['Benign', 'Malware']))
cm = confusion_matrix(y_test, y_pred)
print("Confusion Matrix:")
print(f"  True  Benign  : {cm[0][0]}")
print(f"  False Malware : {cm[0][1]}")
print(f"  False Benign  : {cm[1][0]}")
print(f"  True  Malware : {cm[1][1]}")

