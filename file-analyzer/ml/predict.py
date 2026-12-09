import sys
import json
import os
import warnings
warnings.filterwarnings('ignore')

import joblib  # type: ignore
import numpy as np  # type: ignore


def predict_file(filepath: str) -> dict:
    current_dir = os.path.dirname(os.path.abspath(__file__))
    model_path  = os.path.join(current_dir, 'model.pkl')
    feat_path   = os.path.join(current_dir, 'feature_names.pkl')

    if not os.path.exists(model_path):
        return {
            "error": "Model not found. Please train the model first: python ml/train.py",
            "verdict": "error",
            "confidence": 0
        }

    if not os.path.exists(filepath):
        return {
            "error": f"File not found: {filepath}",
            "verdict": "error",
            "confidence": 0
        }

    try:
        model = joblib.load(model_path)
        feature_cols = joblib.load(feat_path) if os.path.exists(feat_path) else []

        with open(filepath, 'rb') as f:
            data = f.read()

        
        features = _extract_features_from_bytes(data, os.path.basename(filepath))

        is_pe  = features.get('has_mz_header', 0) == 1
        is_elf = features.get('has_elf_header', 0) == 1
        ext_risk = features.get('extension_risk', 0)

        
        if not is_pe and not is_elf and ext_risk < 2:
            return _heuristic_verdict(features, data) #

       
        feature_values = [[features.get(name, 0) for name in feature_cols]]

        prediction    = model.predict(feature_values)[0]
        probabilities = model.predict_proba(feature_values)[0]

        classes = list(model.classes_)
        mal_idx = classes.index(1) if 1 in classes else 1

        malware_prob = float(probabilities[mal_idx])
        benign_prob  = 1.0 - malware_prob

        verdict    = "malware" if prediction == 1 else "benign"
        confidence = malware_prob if verdict == "malware" else benign_prob

        return {
            "verdict":        verdict,
            "confidence":     round(confidence, 4),  # type: ignore
            "malware_prob":   round(malware_prob, 4), # type: ignore
            "benign_prob":    round(benign_prob, 4),
            "file_size":      len(data),
            "entropy":        features.get('entropy', 0),
            "has_mz_header":  bool(features.get('has_mz_header', 0)),
            "extension_risk": int(features.get('extension_risk', 0)),
        }

    except Exception as e:
        return {
            "error":      str(e),
            "verdict":    "error",
            "confidence": 0
        }




import re
import math

HIGH_RISK_EXTENSIONS = {'.exe', '.dll', '.bat', '.cmd', '.vbs', '.ps1',
                        '.scr', '.com', '.msi', '.jar', '.hta'}
MEDIUM_RISK_EXTENSIONS = {'.zip', '.rar', '.7z', '.js', '.py',
                          '.php', '.doc', '.docm', '.xlsm', '.pptm'}

SUSPICIOUS_STRINGS = [
    b'CreateRemoteThread', b'VirtualAlloc', b'WriteProcessMemory',
    b'RegSetValue', b'ShellExecute', b'WScript', b'powershell',
    b'cmd.exe', b'base64', b'socket', b'connect', b'download',
    b'RunPE', b'inject', b'keylog', b'ransomware', b'encrypt',
    b'bitcoin', b'payload', b'shellcode',
]

PHISHING_STRINGS = [
    b'password', b'login', b'verify', b'account', b'update',
    b'banking', b'secure', b'confirm', b'sign-in', b'credential',
    b'billing', b'wallet', b'signin', b'logon', b'identity',
    b'tax', b'invoice', b'shipment', b'delivery', b'parcel',
]

PHISHING_HTML_PATTERNS = [
    rb'<form', rb'type="password"', rb'type=\'password\'',
    rb'method="post"', rb'method=\'post\'',
    rb'action="http', rb'action=\'http\'',
]


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    prob = freq[freq > 0] / len(data)
    return float(-np.sum(prob * np.log2(prob)))


def _extract_features_from_bytes(data: bytes, filename: str = '') -> dict:
    """Extract features from raw file bytes.
    Returns a dict with ALL possible feature names so any model can pick what it needs.
    """
    size = len(data)
    features = {}

    if size == 0:
        return features

    arr = np.frombuffer(data, dtype=np.uint8)

    features['file_size']       = size
    features['entropy']         = round(_shannon_entropy(data), 4)  # type: ignore

    printable = np.sum((arr >= 32) & (arr <= 126))
    features['printable_ratio'] = round(float(printable) / size, 4)  # type: ignore
    features['null_ratio']      = round(float(np.sum(arr == 0)) / size, 4)  # type: ignore
    features['high_byte_ratio'] = round(float(np.sum(arr > 127)) / size, 4)

    features['has_mz_header']   = 1 if data[:2] == b'MZ' else 0  # type: ignore
    features['has_elf_header']  = 1 if data[:4] == b'\x7fELF' else 0

    ext = os.path.splitext(filename)[1].lower()
    if ext in HIGH_RISK_EXTENSIONS:
        features['extension_risk'] = 2
    elif ext in MEDIUM_RISK_EXTENSIONS:
        features['extension_risk'] = 1
    else:
        features['extension_risk'] = 0

    text = data[:200_000]  # type: ignore
    features['url_count']          = len(re.findall(rb'https?://', text, re.IGNORECASE))
    features['ip_count']           = len(re.findall(rb'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', text))
    features['suspicious_strings'] = sum(1 for s in SUSPICIOUS_STRINGS if s.lower() in text.lower())

    run = cur = 1
    for i in range(1, min(len(arr), 50_000)):
        if arr[i] == arr[i - 1]:
            cur += 1
            run = max(run, cur)
        else:
            cur = 1
    features['longest_run']  = run
    features['unique_bytes'] = int(np.sum(np.bincount(arr, minlength=256) > 0))
    features['byte_std']     = round(float(np.std(arr)), 4)  # type: ignore

    # Phishing specific features
    features['phishing_strings'] = sum(1 for s in PHISHING_STRINGS if s.lower() in text.lower())
    features['html_patterns']    = sum(1 for p in PHISHING_HTML_PATTERNS if p in text.lower())
    features['is_html']          = 1 if ext in {'.html', '.htm', '.php', '.asp', '.aspx'} else 0

    return features


def _heuristic_verdict(features: dict, data: bytes) -> dict:
    """Rule-based scoring for non-PE/ELF files (PDFs, images, docs, etc.).

    The ML model is trained exclusively on PE executables and cannot
    reliably classify other file types.  This function provides a
    lightweight heuristic verdict that avoids false-positive "malware"
    calls on ordinary documents.
    """
    score = 0.0   
    
    sus = features.get('suspicious_strings', 0)
    if sus >= 5:
        score += 0.35
    elif sus >= 2:
        score += 0.15
    elif sus >= 1:
        score += 0.05

   
    urls = features.get('url_count', 0)
    ips  = features.get('ip_count', 0)
    if urls + ips > 20:
        score += 0.15
    elif urls + ips > 5:
        score += 0.05

   
    ext_risk = features.get('extension_risk', 0)
    if ext_risk == 1:
        score += 0.10

    
    entropy   = features.get('entropy', 0)
    file_size = features.get('file_size', 0)
    if entropy > 7.9 and file_size < 50_000:
        score += 0.10

  
    printable = features.get('printable_ratio', 1.0)
    if printable < 0.1 and file_size < 100_000:
        score += 0.05

   
    # Phishing Strings
    phi_str = features.get('phishing_strings', 0)
    if phi_str >= 8:
        score += 0.35
    elif phi_str >= 4:
        score += 0.20
    elif phi_str >= 2:
        score += 0.10

    # HTML Phishing Patterns (Form/Password)
    html_p = features.get('html_patterns', 0)
    if features.get('is_html'):
        if html_p >= 3:
            score += 0.40
        elif html_p >= 1:
            score += 0.20
        
        # If it's HTML and has any phishing strings, boost it significantly
        if phi_str >= 2:
            score += 0.25

    score = min(score, 1.0)

    
    if score >= 0.50:
        verdict = "malware"
    elif score >= 0.25:
        verdict = "suspicious"
    else:
        verdict = "benign"

    confidence = score if verdict in ("malware", "suspicious") else 1.0 - score

    return {
        "verdict":        verdict,
        "confidence":     round(confidence, 4), # type: ignore
        "malware_prob":   round(score, 4),
        "benign_prob":    round(1.0 - score, 4), # type: ignore
        "file_size":      len(data),
        "entropy":        features.get('entropy', 0),
        "has_mz_header":  False,
        "extension_risk": int(features.get('extension_risk', 0)),
        "method":         "heuristic",  
    }


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(json.dumps({
            "error":      "No file path provided",
            "verdict":    "error",
            "confidence": 0
        }))
        sys.exit(1)

    result = predict_file(sys.argv[1])
    print(json.dumps(result))

