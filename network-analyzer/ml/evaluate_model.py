import pandas as pd
import numpy as np
import os
import joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
from train_network import extract_ip_features, generate_enriched_ips, COLUMNS, DATA_PATH, MODEL_PATH, FEATURE_NAMES

def evaluate():
    if not os.path.exists(MODEL_PATH):
        print(f"[!] Model not found at {MODEL_PATH}. Please train it first.")
        return

    print(f"[*] Loading model...")
    data = joblib.load(MODEL_PATH)
    model = data['model']
    scaler = data['scaler']
    
    print(f"[*] Loading data for evaluation...")
    if not os.path.exists(DATA_PATH):
        print(f"[!] UNSW dataset not found at {DATA_PATH}. Evaluating on enriched IPs only.")
        unsw_ips = []
    else:
        try:
            df = pd.read_csv(DATA_PATH, names=COLUMNS, low_memory=False)
            df['Label'] = pd.to_numeric(df['Label'], errors='coerce').fillna(0).astype(int)
            ip_stats = df.groupby('srcip')['Label'].agg(['sum', 'count']).reset_index()
            ip_stats['Label'] = (ip_stats['sum'] > 0).astype(int)
            unsw_ips = list(zip(ip_stats['srcip'], ip_stats['Label']))
        except Exception as e:
            print(f"[!] Error loading UNSW: {e}. Evaluating on enriched IPs only.")
            unsw_ips = []

    enriched_ips = generate_enriched_ips()
    all_ip_data = unsw_ips + enriched_ips
    
    # Remove duplicates
    seen_ips = {}
    unique_ip_data = []
    for ip, label in all_ip_data:
        if ip in seen_ips:
            if label == 1:
                seen_ips[ip] = 1
        else:
            seen_ips[ip] = label
            
    for ip, label in seen_ips.items():
        unique_ip_data.append((ip, label))
        
    print(f"[+] Total unique IPs for evaluation: {len(unique_ip_data)}")

    print("[*] Preprocessing features...")
    X_raw = []
    y_raw = []
    for ip, label in unique_ip_data:
        feats = extract_ip_features(ip)
        X_raw.append(feats)
        y_raw.append(label)
        
    X = np.array(X_raw)
    y = np.array(y_raw)
    
    # Stratify and split to verify test set performance
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    X_test_scaled = scaler.transform(X_test)
    X_train_scaled = scaler.transform(X_train)

    print("\n" + "="*50)
    print(" MODEL EVALUATION REPORT ")
    print("="*50)

    # 1. Test Performance
    y_pred_test = model.predict(X_test_scaled)
    test_acc = accuracy_score(y_test, y_pred_test)
    
    print(f"\n[+] TEST ACCURACY: {test_acc * 100:.2f}%")
    print("\n[+] CLASSIFICATION REPORT (TEST):")
    print(classification_report(y_test, y_pred_test, target_names=['Benign', 'Malicious']))

    print("\n[+] CONFUSION MATRIX (TEST):")
    cm = confusion_matrix(y_test, y_pred_test)
    print(cm)
    
    # 2. Training Performance (to check for overfitting)
    y_pred_train = model.predict(X_train_scaled)
    train_acc = accuracy_score(y_train, y_pred_train)
    
    print("\n" + "="*50)
    print(" OVERFITTING ANALYSIS ")
    print("="*50)
    print(f"Training Accuracy: {train_acc * 100:.2f}%")
    print(f"Test Accuracy:     {test_acc * 100:.2f}%")
    
    diff = train_acc - test_acc
    print(f"Accuracy Gap:      {diff * 100:.2f}%")

    if diff > 0.05:
        print("\n[!] WARNING: Model might be OVERFITTING (Gap > 5%).")
    elif diff < -0.05:
        print("\n[!] WARNING: Model might be UNDERFITTING (Strange gap).")
    else:
        print("\n[OK] Model is GENERALIZING WELL (Gap < 5%).")

    # 3. Feature Importance Analysis
    print("\n" + "="*50)
    print(" FEATURE IMPORTANCE ANALYSIS ")
    print("="*50)
    importances = model.feature_importances_
    for name, imp in zip(FEATURE_NAMES, importances):
        print(f"{name:<22}: {imp:.4f} ({imp*100:.1f}%)")

if __name__ == "__main__":
    evaluate()
