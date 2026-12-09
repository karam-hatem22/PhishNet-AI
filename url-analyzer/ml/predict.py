import sys
import json
import os
import joblib # type: ignore
import warnings
import re
from url_features import URLFeatureExtractor  # type: ignore

warnings.filterwarnings('ignore')


# 0.40 عشان يلقط شكوك الـ Phishing حتى لو مش متأكد 100%
CONFIDENCE_THRESHOLD = 0.40

# مواقع مشهورة مضمونة — لو الدومين ينتهي بيها → safe مباشرة
KNOWN_SAFE_DOMAINS = [
    'google.com', 'youtube.com', 'facebook.com', 'twitter.com',
    'instagram.com', 'linkedin.com', 'microsoft.com', 'apple.com',
    'amazon.com', 'wikipedia.org', 'github.com', 'stackoverflow.com',
    'reddit.com', 'netflix.com', 'spotify.com', 'whatsapp.com',
    'zoom.us', 'dropbox.com', 'adobe.com', 'cloudflare.com',
]


current_dir = os.path.dirname(os.path.abspath(__file__))
model_path = os.path.join(current_dir, 'model.pkl')
features_path = os.path.join(current_dir, 'features.pkl')

MODEL = None
PIPELINE = None

def load_assets():
    global MODEL, PIPELINE

    if MODEL is None or PIPELINE is None:
        if not os.path.exists(model_path) or not os.path.exists(features_path):
            raise FileNotFoundError("Model or features not found. Train first.")

        MODEL = joblib.load(model_path)
        PIPELINE = joblib.load(features_path)


def normalize_url(url):
    url = url.strip()
    if not re.match(r'^https?://', url):
        url = 'http://' + url
    return url


def get_domain(url):
    """استخرج الدومين الأساسي من الرابط"""
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        hostname = parsed.hostname or ''
        # إزالة www.
        if hostname.startswith('www.'):
            hostname = hostname[4:]
        return hostname.lower()
    except:
        return ''


def is_known_safe(url):
    """هل الرابط ينتمي لموقع مشهور وآمن؟
    الدومين لازم يكون هو نفسه safe domain أو subdomain مباشر منه فقط.
    بنتحقق برضو إن الـ path مش بيحاكي موقع تاني (phishing محتمل).
    """
    domain = get_domain(url)
    if not domain:
        return False
    # الدومين يكون هو safe domain نفسه أو subdomain مباشر منه
    is_safe_domain = any(
        domain == safe or domain.endswith('.' + safe)
        for safe in KNOWN_SAFE_DOMAINS
    )
    if not is_safe_domain:
        return False
    # تحقق إضافي: لو الـ path فيه كلمات زي verify/login مع brand تانية → مش آمن
    path = url.lower()
    suspicious_path_keywords = ['verify', 'signin', 'update', 'confirm', 'password', 'credential']
    if any(kw in path for kw in suspicious_path_keywords):
        return False
    return True


def predict_url(url):
    try:
        url = normalize_url(url)

        # ✅ تحقق أولاً: هل من مواقع موثوقة ومشهورة؟
        if is_known_safe(url):
            return {
                "url": url,
                "verdict": "safe",
                "confidence": 1.0,
                "probabilities": {
                    "phishing": 0.0,
                    "safe": 1.0
                },
                "note": "Known trusted domain"
            }

        load_assets()

        transformed = PIPELINE.transform([url])  # type: ignore

        prediction = MODEL.predict(transformed)[0]  # type: ignore
        probabilities = MODEL.predict_proba(transformed)[0]

        phishing_prob = float(probabilities[1])
        safe_prob = float(probabilities[0])

        confidence = max(phishing_prob, safe_prob)

        # منطق الحكم المطور:
        # - لو احتمال الفيشنج عالي (> 0.5) → phishing
        # - لو فيه شكوك معقولة (> 0.2) → suspicious
        # - غير كده → safe
        if phishing_prob > 0.5:
            verdict = "phishing"
        elif phishing_prob > 0.2:
            verdict = "suspicious"
        else:
            verdict = "safe"

        return {
            "url": url,
            "verdict": verdict,
            "confidence": round(max(phishing_prob, safe_prob), 4),
            "probabilities": {
                "phishing": round(phishing_prob, 4),
                "safe": round(safe_prob, 4)
            }
        }

    except FileNotFoundError as e:
        return {
            "error": str(e),
            "verdict": "error",
            "confidence": 0
        }

    except Exception as e:
        return {
            "error": str(e),
            "verdict": "error",
            "confidence": 0
        }


if __name__ == '__main__':
    # Mode 1: Batch Testing (like test_fix.py)
    if len(sys.argv) < 2:
        test_urls = [
            "https://dulms.deltauniv.edu.eg/login.aspx",
            "http://paypal.secure-login.com/verify",
            "https://www.google.com"
        ]
        
        print("\n=== PhishNet AI Batch Test Mode ===")
        print(f"{'URL':<50} | {'Verdict':<10} | {'Confidence':<10}")
        print("-" * 80)
        
        from url_features import extract_features, FEATURE_NAMES
        
        for url in test_urls:
            result = predict_url(url)
            
            # Print main result
            verdict = result.get('verdict', 'error').capitalize()
            conf = result.get('confidence', 0)
            print(f"{url:<50} | {verdict:<10} | {conf:.4f}")
            
            # Print debug features (The Fix Verification)
            try:
                feat_values = extract_features(url)
                feat_dict = dict(zip(FEATURE_NAMES, feat_values))
                print(f"   [Debug] is_trusted_tld: {feat_dict['is_trusted_tld']}, "
                      f"is_institutional: {feat_dict['is_institutional']}, "
                      f"keyword_in_path: {feat_dict['keyword_in_path']}")
            except Exception as e:
                print(f"   [Debug] Error extracting features: {e}")
            print("-" * 80)
            
        sys.exit(0)

    # Mode 2: CLI/Server Analysis (JSON Output)
    url_to_test = sys.argv[1] #1. يستقبل الرابط المُمرر من خادم Node.js
    result = predict_url(url_to_test) #2 يستدعي ميثود التنبؤ ويقوم بحساب النتيجة
    print(json.dumps(result, indent=2))

    