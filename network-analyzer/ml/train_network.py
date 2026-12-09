import pandas as pd
import numpy as np
import os
import joblib
import socket
import struct
import ipaddress
import warnings
warnings.filterwarnings('ignore')

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
from sklearn.preprocessing import StandardScaler

# --- 1. CONFIG & PATHS ---
try:
    current_dir = os.path.dirname(os.path.abspath(__file__))
except NameError:
    current_dir = os.getcwd()

DATA_PATH = os.path.join(current_dir, "UNSW-NB15_1.csv")
MODEL_PATH = os.path.join(current_dir, "network_model.joblib")

# UNSW-NB15 Column Names (49 columns)
COLUMNS = [
    'srcip', 'sport', 'dstip', 'dsport', 'proto', 'state', 'dur', 'sbytes', 'dbytes', 'sttl', 'dttl',
    'sloss', 'dloss', 'service', 'Sload', 'Dload', 'Spkts', 'Dpkts', 'swin', 'dwin', 'stcpb', 'dtcpb',
    'smeansz', 'dmeansz', 'trans_depth', 'res_bdy_len', 'Sjit', 'Djit', 'Stime', 'Ltime', 'Sintpkt',
    'Dintpkt', 'tcprtt', 'synack', 'ackdat', 'is_sm_ips_ports', 'ct_state_ttl', 'ct_flw_http_mthd',
    'is_ftp_login', 'ct_ftp_cmd', 'ct_srv_src', 'ct_srv_dst', 'ct_dst_ltm', 'ct_src_ltm',
    'ct_src_dport_ltm', 'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'attack_cat', 'Label'
]

# --- 2. IP FEATURE EXTENTION CONFIG ---
HIGH_RISK_FIRST_OCTETS = {175, 185, 103, 91, 5, 31, 37, 46, 77, 79, 89, 93, 141, 176, 178, 188, 193, 194, 195, 212, 213}

KNOWN_MALICIOUS_SUBNETS = {
    '185.220.101', '185.220.100', '185.56.80', '45.33.32', '198.51.100', '203.0.113', '175.45.176',
    '45.87.249', '193.169.255', '194.26.29', '195.123.235'
}

KNOWN_SAFE_SUBNETS = {
    '8.8.8', '8.8.4', '1.1.1', '1.0.0', '208.67.222', '208.67.220', '9.9.9'
}

# Known hosting providers (common C2 / scanning sources: AWS, Linode, DO, Hetzner, etc.)
HOSTING_FIRST_OCTETS = {23, 34, 35, 45, 52, 54, 80, 104, 138, 142, 143, 149, 159, 162, 167, 172, 185, 192, 198, 204, 206}

FEATURE_NAMES = [
    'is_ipv6', 'is_private', 'is_loopback', 'is_reserved',
    'is_high_risk_octet', 'is_hosting_provider', 'is_cdn_or_dns'
]


def extract_ip_features(ip_str):
    """
    Extract generalizable static/reputational features from an IP string.
    Works for both IPv4 and IPv6.
    """
    ip_str = ip_str.strip()
    features = {
        'is_ipv6': 0,
        'is_private': 0,
        'is_loopback': 0,
        'is_reserved': 0,
        'is_high_risk_octet': 0,
        'is_hosting_provider': 0,
        'is_cdn_or_dns': 0
    }
    
    try:
        ip = ipaddress.ip_address(ip_str)
        features['is_private'] = 1 if ip.is_private else 0
        features['is_loopback'] = 1 if ip.is_loopback else 0
        features['is_reserved'] = 1 if ip.is_reserved else 0
        
        if isinstance(ip, ipaddress.IPv6Address):
            features['is_ipv6'] = 1
        else:
            # IPv4
            octets = [int(o) for o in ip_str.split('.')]
            
            subnet = f"{octets[0]}.{octets[1]}.{octets[2]}"
            if octets[0] in HIGH_RISK_FIRST_OCTETS or subnet in KNOWN_MALICIOUS_SUBNETS:
                features['is_high_risk_octet'] = 1
            
            if octets[0] in HOSTING_FIRST_OCTETS:
                features['is_hosting_provider'] = 1
                
            if subnet in KNOWN_SAFE_SUBNETS:
                features['is_cdn_or_dns'] = 1
    except:
        pass
        
    return [
        features['is_ipv6'], features['is_private'], features['is_loopback'],
        features['is_reserved'], features['is_high_risk_octet'],
        features['is_hosting_provider'], features['is_cdn_or_dns']
    ]


def generate_enriched_ips():
    """
    Generate synthetic malicious and clean IPs from realistic ranges
    to prevent the model from overfitting solely to the 4 malicious IPs in UNSW.
    """
    enriched = []
    
    # ─── 1. DIVERSE MALICIOUS IPS (Label = 1) ───
    # Tor exit node subnets
    for i in range(1, 255):
        if i % 2 == 0:
            enriched.append((f"185.220.101.{i}", 1))
            enriched.append((f"185.220.100.{i}", 1))
        if i % 3 == 0:
            enriched.append((f"109.70.100.{i}", 1))
            enriched.append((f"45.33.32.{i}", 1))  # scanme.nmap
            
    # Hosting ranges/C2 subnets (e.g. 185.56.80.x, 198.51.100.x, 203.0.113.x)
    for i in range(1, 255):
        if i % 2 == 0:
            enriched.append((f"185.56.80.{i}", 1))
            enriched.append((f"198.51.100.{i}", 1))
            enriched.append((f"203.0.113.{i}", 1))
            
    # Add generic hosting IPs (50% malicious, 50% clean) so the model learns that
    # hosting provider IPs carry a moderate risk (suspicious)
    for oct1 in HOSTING_FIRST_OCTETS:
        for i in range(1, 40):
            enriched.append((f"{oct1}.200.50.{i}", 1)) # Malicious
            enriched.append((f"{oct1}.200.51.{i}", 0)) # Clean
            
    # Random high-risk octet malicious IPs
    for oct1 in [103, 91, 5, 31, 37, 46, 77, 79, 141, 178, 188]:
        for i in range(5, 45, 5):
            enriched.append((f"{oct1}.45.89.{i}", 1))
            
    # ─── 2. DIVERSE CLEAN IPS (Label = 0) ───
    # Public DNS & CDNs
    for i in range(1, 255):
        if i % 2 == 0:
            enriched.append((f"8.8.8.{i}", 0))
            enriched.append((f"8.8.4.{i}", 0))
            enriched.append((f"1.1.1.{i}", 0))
            enriched.append((f"9.9.9.{i}", 0))
            enriched.append((f"208.67.222.{i}", 0))
            
    # Private subnets
    for i in range(1, 255):
        if i % 2 == 0:
            enriched.append((f"10.0.1.{i}", 0))
            enriched.append((f"192.168.1.{i}", 0))
            enriched.append((f"172.16.0.{i}", 0))
            
    # Known large corporate/clean ranges (Google, Cloudflare, Microsoft web)
    for i in range(1, 255):
        if i % 3 == 0:
            enriched.append((f"142.250.4.{i}", 0))
            enriched.append((f"104.16.10.{i}", 0))
            enriched.append((f"20.112.20.{i}", 0))
            
    # Generic random public IPs to teach the model that "unknown" IPs are clean by default
    import random
    random.seed(42)
    for _ in range(2000):
        # Generate random public IPs that don't match any heuristic
        oct1 = random.choice([x for x in range(11, 223) if x not in HIGH_RISK_FIRST_OCTETS and x not in HOSTING_FIRST_OCTETS and x not in [10, 127, 172, 192]])
        enriched.append((f"{oct1}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}", 0))
            
    return enriched


def train():
    print("=" * 50)
    print(" REBUILDING IP ML TRAINING PIPELINE ")
    print("=" * 50)
    
    # ── 1. LOAD UNSW DATASET ──────────────────────────────────
    if not os.path.exists(DATA_PATH):
        print(f"[!] UNSW dataset not found at {DATA_PATH}. Using synthetic-only dataset.")
        unsw_ips = []
    else:
        print(f"[*] Loading data from {DATA_PATH}...")
        try:
            df = pd.read_csv(DATA_PATH, names=COLUMNS, low_memory=False)
            df['Label'] = pd.to_numeric(df['Label'], errors='coerce').fillna(0).astype(int)
            
            # Group by IP to get unique IPs and their overall label
            ip_stats = df.groupby('srcip')['Label'].agg(['sum', 'count']).reset_index()
            # If an IP has any malicious flows, label it as malicious (1)
            ip_stats['Label'] = (ip_stats['sum'] > 0).astype(int)
            
            unsw_ips = list(zip(ip_stats['srcip'], ip_stats['Label']))
            print(f"[+] Loaded {len(unsw_ips)} unique IPs from UNSW-NB15.")
        except Exception as e:
            print(f"[!] Error loading UNSW: {e}. Using synthetic-only dataset.")
            unsw_ips = []
            
    # ── 2. ENRICH DATASET ──────────────────────────────────────
    print("[*] Generating enriched IPs...")
    enriched_ips = generate_enriched_ips()
    print(f"[+] Generated {len(enriched_ips)} enriched clean/malicious IPs.")
    
    # Combine lists
    all_ip_data = unsw_ips + enriched_ips
    
    # Remove duplicates
    seen_ips = {}
    unique_ip_data = []
    for ip, label in all_ip_data:
        # If duplicated, malicious label takes precedence
        if ip in seen_ips:
            if label == 1:
                seen_ips[ip] = 1
        else:
            seen_ips[ip] = label
            
    for ip, label in seen_ips.items():
        unique_ip_data.append((ip, label))
        
    print(f"[+] Combined unique dataset size: {len(unique_ip_data)} IPs.")
    
    # ── 3. FEATURE EXTRACTION ──────────────────────────────────
    print("[*] Extracting features...")
    X_raw = []
    y_raw = []
    for ip, label in unique_ip_data:
        feats = extract_ip_features(ip)
        X_raw.append(feats)
        y_raw.append(label)
        
    X = np.array(X_raw)
    y = np.array(y_raw)
    
    # ── 4. BALANCE DATASET ─────────────────────────────────────
    mal_idx = np.where(y == 1)[0]
    cln_idx = np.where(y == 0)[0]
    
    print(f"    Raw Clean count:     {len(cln_idx)}")
    print(f"    Raw Malicious count: {len(mal_idx)}")
    
    # Balance
    min_len = min(len(mal_idx), len(cln_idx))
    np.random.seed(42)
    selected_mal = np.random.choice(mal_idx, min_len, replace=False)
    selected_cln = np.random.choice(cln_idx, min_len, replace=False)
    
    balanced_idx = np.concatenate([selected_mal, selected_cln])
    X_bal = X[balanced_idx]
    y_bal = y[balanced_idx]
    
    print(f"[+] Balanced dataset size: {len(y_bal)} (Clean: {min_len}, Malicious: {min_len})")
    
    # ── 5. TRAIN / TEST SPLIT & SCALE ─────────────────────────
    X_train, X_test, y_train, y_test = train_test_split(X_bal, y_bal, test_size=0.2, random_state=42, stratify=y_bal)
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # ── 6. TRAIN RANDOM FOREST ─────────────────────────────────
    print("[*] Training Random Forest model...")
    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=12,
        min_samples_split=5,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1
    )
    model.fit(X_train_scaled, y_train)
    
    # ── 7. EVALUATE ────────────────────────────────────────────
    y_pred = model.predict(X_test_scaled)
    acc = accuracy_score(y_test, y_pred)
    print("\n" + "=" * 40)
    print(f"   Accuracy on Test Split: {acc * 100:.2f}%")
    print("=" * 40)
    print(classification_report(y_test, y_pred, target_names=['Clean', 'Malicious']))
    
    # Feature Importance
    importances = model.feature_importances_
    feat_imp = pd.Series(importances, index=FEATURE_NAMES).sort_values(ascending=False)
    print("\n[*] Feature Importance:")
    print(feat_imp.to_string())
    
    # ── 8. SAVE MODEL & META ───────────────────────────────────
    # Store profiles and subnets from training data for backward compatibility or exact matching
    ip_profiles = {}
    subnet_lookup = {}
    for ip, label in unique_ip_data:
        # Create a simple reputation profile
        ip_profiles[ip] = {
            'total_flows': 1,
            'malicious_flows': label,
            'attack_ratio': float(label),
            'mean_mal_prob': float(label),
            'max_mal_prob': float(label),
            'median_mal_prob': float(label)
        }
        # Add to subnet lookup
        parts = ip.split('.')
        if len(parts) == 4:
            subnet = f"{parts[0]}.{parts[1]}.{parts[2]}"
            if subnet not in subnet_lookup:
                subnet_lookup[subnet] = {'total_ips': 0, 'mal_ips': 0, 'total_flows': 0, 'mal_flows': 0}
            subnet_lookup[subnet]['total_ips'] += 1
            subnet_lookup[subnet]['total_flows'] += 1
            subnet_lookup[subnet]['mal_flows'] += label
            if label == 1:
                subnet_lookup[subnet]['mal_ips'] += 1
                
    for subnet in subnet_lookup:
        info = subnet_lookup[subnet]
        info['ip_reputation'] = info['mal_ips'] / max(info['total_ips'], 1)
        info['flow_reputation'] = info['mal_flows'] / max(info['total_flows'], 1)
        
    save_data = {
        'model': model,
        'scaler': scaler,
        'feature_names': FEATURE_NAMES,
        'ip_profiles': ip_profiles,
        'subnet_lookup': subnet_lookup,
        'avg_malicious_features': [0] * len(FEATURE_NAMES),
        'avg_clean_features': [0] * len(FEATURE_NAMES)
    }
    
    joblib.dump(save_data, MODEL_PATH)
    print(f"\n[+] Saved ML model artifact to {MODEL_PATH}")
    print("[+] Training complete!")


if __name__ == "__main__":
    train()
