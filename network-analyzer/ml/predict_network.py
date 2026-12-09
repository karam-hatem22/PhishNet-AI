import sys
import os
import joblib
import json
import socket
import struct
import ipaddress
import warnings
warnings.filterwarnings('ignore')

import numpy as np

# --- CONFIG & PATHS ---
try:
    current_dir = os.path.dirname(os.path.abspath(__file__))
except NameError:
    current_dir = os.getcwd()

MODEL_PATH = os.path.join(current_dir, "network_model.joblib")

# --- IP FEATURE EXTRACTION CONFIG (Must match train_network.py) ---
HIGH_RISK_FIRST_OCTETS = {175, 185, 103, 91, 5, 31, 37, 46, 77, 79, 89, 93, 141, 176, 178, 188, 193, 194, 195, 212, 213}

KNOWN_MALICIOUS_SUBNETS = {
    '185.220.101', '185.220.100', '185.56.80', '45.33.32', '198.51.100', '203.0.113', '175.45.176',
    '45.87.249', '193.169.255', '194.26.29', '195.123.235'
}

KNOWN_SAFE_SUBNETS = {
    '8.8.8', '8.8.4', '1.1.1', '1.0.0', '208.67.222', '208.67.220', '9.9.9'
}

HOSTING_FIRST_OCTETS = {23, 34, 35, 45, 52, 54, 80, 104, 138, 142, 143, 149, 159, 162, 167, 172, 185, 192, 198, 204, 206}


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


# Global cache for loaded model and scaler
_model_cache = None
_scaler_cache = None

def predict(ip_address):
    global _model_cache, _scaler_cache

    if not os.path.exists(MODEL_PATH):
        return {"error": "Model file not found. Please train the model first."}

    try:
        if _model_cache is None or _scaler_cache is None:
            data = joblib.load(MODEL_PATH)
            _model_cache = data['model']
            _scaler_cache = data['scaler']

        model = _model_cache
        scaler = _scaler_cache

        # --- 1. Validate IP and check Private / Loopback ---
        try:
            ip_obj = ipaddress.ip_address(ip_address)
            if ip_obj.is_private or ip_obj.is_loopback:
                return {
                    "target":      ip_address,
                    "verdict":     "clean",
                    "score":       0.0,
                    "method":      "Heuristic",
                    "explanation": "عنوان شبكة محلي/خاص - آمن بطبيعته ولا يشكل خطراً خارجياً."
                }
        except ValueError:
            return {
                "target":      ip_address,
                "verdict":     "error",
                "score":       0.0,
                "method":      "Validation",
                "explanation": "عنوان IP غير صالح أو يحتوي على أرقام غير صحيحة (مثل الأرقام الأكبر من 255). الرجاء إدخال عنوان صحيح."
            }

        # --- 2. Extract Features and Predict ---
        feats = extract_ip_features(ip_address)
        feats_scaled = scaler.transform([feats])
        
        probs = model.predict_proba(feats_scaled)[0]
        mal_prob = float(probs[1]) if len(probs) > 1 else 0.0

        # --- 3. Determine Verdict & Explanation ---
        if mal_prob >= 0.50:
            verdict = "malicious"
        elif mal_prob >= 0.15:
            verdict = "suspicious"
        else:
            verdict = "clean"

        explanation = (
            f"قام موديل الذكاء الاصطناعي بتحليل خصائص الـ IP وتوقع نسبة خطورة تقدر بـ {int(mal_prob * 100)}%. "
        )
        if verdict == "malicious":
            explanation += "يُظهر هذا الـ IP مؤشرات عالية الخطورة مرتبطة بعمليات المسح (Scanning) أو شبكات Tor أو خوادم الاستضافة المشبوهة."
        elif verdict == "suspicious":
            explanation += "يُظهر هذا الـ IP عوامل خطورة متوسطة (مثل نطاق شركات الاستضافة أو أرقام أولية عالية الخطورة) ويستدعي الحذر."
        else:
            explanation += "لم يتم اكتشاف أنماط تهديد ملحوظة أو مؤشرات خبيثة لهذا الـ IP."

        return {
            "target":      ip_address,
            "verdict":     verdict,
            "score":       round(mal_prob, 2),
            "method":      "ML (IP Pattern Recognition)",
            "explanation": explanation
        }

    except Exception as e:
        return {"error": str(e)}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps(predict("1.2.3.4")))
    else:
        ip = sys.argv[1]
        print(json.dumps(predict(ip)))
