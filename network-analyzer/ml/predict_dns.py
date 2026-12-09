import sys
import joblib
import numpy as np
import math
import os
import json
import re
import tldextract
from collections import Counter
import difflib

# ─── Feature Engineering (must match train_dns.py exactly) ───────────────────

def calculate_entropy(text):
    if not text or len(text) == 0:
        return 0.0
    probs = [n / len(text) for n in Counter(text).values()]
    return -sum(p * math.log2(p) for p in probs)

def ngram_entropy(text, n=2):
    if len(text) < n:
        return 0.0
    ngrams = [text[i:i+n] for i in range(len(text) - n + 1)]
    return calculate_entropy(''.join(ngrams))

COMMON_LEGIT_WORDS = {
    'google', 'facebook', 'amazon', 'microsoft', 'apple', 'twitter',
    'youtube', 'instagram', 'linkedin', 'netflix', 'github', 'reddit',
    'mail', 'news', 'blog', 'shop', 'store', 'app', 'web', 'api',
    'cdn', 'static', 'media', 'img', 'images', 'video', 'support',
    'help', 'docs', 'wiki', 'forum', 'login', 'auth', 'secure'
}

COMMON_TLD_LEGIT = {'com', 'org', 'net', 'edu', 'gov', 'io', 'co', 'uk', 'de', 'fr'}

def extract_features(domain):
    domain = str(domain).lower().strip()
    domain = re.sub(r'^https?://', '', domain).split('/')[0]

    ext  = tldextract.extract(domain)
    sld  = ext.domain if ext.domain else domain
    tld  = ext.suffix  if ext.suffix  else ''
    full = f"{sld}.{tld}" if tld else sld

    sld_len = len(sld) if sld else 1

    f1_sld_length      = sld_len
    f2_entropy         = calculate_entropy(sld)
    f3_bigram_entropy  = ngram_entropy(sld, 2)
    f4_digit_count     = sum(c.isdigit() for c in sld)
    f5_hyphen_count    = sld.count('-')
    f6_vowel_ratio     = sum(c in 'aeiou' for c in sld) / sld_len
    f7_digit_ratio     = f4_digit_count / sld_len
    f8_consonant_ratio = sum(c.isalpha() and c not in 'aeiou' for c in sld) / sld_len

    consonant_runs = re.findall(r'[^aeiou0-9\-\.]+', sld)
    f9_max_consonant_run = max((len(r) for r in consonant_runs), default=0)

    f10_unique_char_ratio = len(set(sld)) / sld_len if sld_len > 0 else 0

    parts = domain.split('.')
    f11_subdomain_count = max(0, len(parts) - 2)

    f12_full_length    = len(full)
    f13_full_digit_ratio = sum(c.isdigit() for c in full) / len(full) if full else 0
    f14_has_known_word = int(any(w in sld for w in COMMON_LEGIT_WORDS))
    f15_common_tld     = int(tld.lower() in COMMON_TLD_LEGIT)
    f16_starts_with_digit = int(sld[0].isdigit()) if sld else 0
    f17_ends_with_digit   = int(sld[-1].isdigit()) if sld else 0

    trigrams = [sld[i:i+3] for i in range(len(sld)-2)] if len(sld) >= 3 else []
    f18_max_trigram_freq = max(Counter(trigrams).values(), default=0)

    f19_hex_ratio     = len(re.findall(r'[0-9a-f]', sld)) / sld_len if sld_len > 0 else 0
    f20_special_ratio = sum(not c.isalnum() and c != '-' for c in sld) / sld_len if sld_len > 0 else 0

    return [
        f1_sld_length, f2_entropy, f3_bigram_entropy, f4_digit_count,
        f5_hyphen_count, f6_vowel_ratio, f7_digit_ratio, f8_consonant_ratio,
        f9_max_consonant_run, f10_unique_char_ratio, f11_subdomain_count,
        f12_full_length, f13_full_digit_ratio, f14_has_known_word,
        f15_common_tld, f16_starts_with_digit, f17_ends_with_digit,
        f18_max_trigram_freq, f19_hex_ratio, f20_special_ratio
    ]

# ─── Phishing & Heuristic Risk Engine ────────────────────────────────────────

TARGET_BRANDS = ['paypal', 'apple', 'microsoft', 'google', 'facebook', 'amazon', 'netflix', 'chase', 'bank', 'whatsapp', 'instagram']
PHISHING_KEYWORDS = ['secure', 'login', 'verify', 'account', 'password', 'update', 'alert', 'confirm', 'banking', 'support', 'auth', 'service']

def analyze_phishing_risk(domain):
    domain = str(domain).lower().strip()
    domain = re.sub(r'^https?://', '', domain).split('/')[0]
    ext = tldextract.extract(domain)
    sld = ext.domain if ext.domain else domain
    
    risk_score = 0
    signals = []
    
    EXPECTED_BRAND_TLDS = {
        'paypal': ['com'], 'apple': ['com'], 'microsoft': ['com'], 
        'google': ['com'], 'facebook': ['com'], 'amazon': ['com', 'co.uk', 'de', 'eg'], 
        'netflix': ['com'], 'chase': ['com'], 'bank': ['com'], 
        'whatsapp': ['com'], 'instagram': ['com']
    }
    
    # 1. Brand Impersonation Risk
    is_exact_brand = sld in TARGET_BRANDS
    if is_exact_brand:
        expected_tlds = EXPECTED_BRAND_TLDS.get(sld, ['com'])
        if ext.suffix.lower() in expected_tlds:
            risk_score -= 20
            signals.append(f"✅ تم اكتشاف نطاق علامة تجارية نقي ({sld}.{ext.suffix}).")
        else:
            risk_score += 85
            signals.append(f"🚨 خطر انتحال العلامة التجارية: يستخدم النطاق اسم العلامة التجارية الدقيق '{sld}' مع امتداد غير رسمي (.{ext.suffix}).")
    else:
        for brand in TARGET_BRANDS:
            if brand in sld:
                risk_score += 60
                signals.append(f"🚨 خطر انتحال العلامة التجارية: النطاق يحاكي العلامة التجارية المعروفة '{brand}'.")
                break
            
            # Check for leetspeak/typosquatting
            normalized_sld = sld.replace('0', 'o').replace('1', 'l').replace('3', 'e').replace('4', 'a').replace('5', 's').replace('8', 'b')
            if brand in normalized_sld:
                risk_score += 70
                signals.append(f"🚨 خطر انتحال العلامة التجارية: يستخدم النطاق حروفا مشابهة/أخطاء مطبعية لمحاكاة '{brand}'.")
                break
                
            # Check for string similarity
            if len(brand) >= 5:
                similarity = difflib.SequenceMatcher(None, brand, sld).ratio()
                if similarity >= 0.82:
                    risk_score += 70
                    signals.append(f"🚨 خطر انتحال العلامة التجارية: النطاق مشابه جدا للعلامة التجارية '{brand}' (أخطاء مطبعية متعمدة).")
                    break
                
    # 2. Social Engineering Keywords
    keyword_count = sum(1 for kw in PHISHING_KEYWORDS if kw in sld)
    if keyword_count > 0:
        risk_score += (keyword_count * 25)
        signals.append(f"⚠️ نمط الهندسة الاجتماعية: تم العثور على {keyword_count} كلمة/كلمات مرتبطة بالتصيد الاحتيالي.")
        
    # 3. Structural Deception Patterns
    hyphen_count = sld.count('-')
    if hyphen_count >= 2:
        risk_score += 20
        signals.append("⚠️ خداع هيكلي: اسم نطاق طويل موصول بعدة فواصل.")
        
    if ext.subdomain and ext.subdomain.count('.') >= 1:
        risk_score += 30
        signals.append("⚠️ خداع هيكلي: نطاقات فرعية متعددة مشبوهة.")

    # 4. Intent Simulation
    if risk_score >= 50:
        signals.append("🚨 محاكاة النية: يحاول النطاق بشدة أن يبدو كصفحة أمان/تسجيل دخول رسمية.")

    # Bound the score
    risk_score = max(0, min(100, risk_score))
    return risk_score, signals

# ─── Prediction ───────────────────────────────────────────────────────────────

def predict_dns(domain):
    base_path  = os.path.dirname(os.path.abspath(__file__))
    model_path = os.path.join(base_path, 'dns_model.pkl')

    if not os.path.exists(model_path):
        return {"error": "DNS model not found. Please run train_dns.py first."}

    # ML Model (DGA Detection)
    try:
        saved = joblib.load(model_path)
        model = saved['model'] if isinstance(saved, dict) else saved
        
        features   = np.array([extract_features(domain)])
        prediction = model.predict(features)[0]
        proba      = model.predict_proba(features)[0]
        ml_confidence = float(proba[prediction])
        dga_prob   = float(proba[1])
    except Exception as e:
        return {"error": f"Prediction error: {str(e)}"}

    ml_score_100 = round(dga_prob * 100, 2)
    ml_signals = []
    if prediction == 1:
        ml_signals.append(f"🚨 تحليل تعلم الآلة (DGA): تم اكتشاف عشوائية عالية (بنسبة احتمالية {ml_score_100}%).")

    # Heuristic Engine (Phishing/Brand Impersonation)
    phish_score_100, phish_signals = analyze_phishing_risk(domain)

    # Combine Results
    final_risk_100 = max(ml_score_100, phish_score_100)
    final_confidence = round(ml_confidence * 100, 2) if final_risk_100 == ml_score_100 else 90.0

    if final_risk_100 >= 60:
        final_label = "خبيث (MALICIOUS)"
        verdict = "malicious"
    elif final_risk_100 >= 30:
        final_label = "مشبوه (SUSPICIOUS)"
        verdict = "suspicious"
    else:
        final_label = "نظيف (CLEAN)"
        verdict = "clean"

    # Combine all signals for the "Reason"
    combined_reasons = phish_signals + ml_signals
    if not combined_reasons:
        combined_reasons.append("✅ اسم قصير ونظيف وغير وصفي بدون أي أنماط تصيد أو DGA.")

    # Output matching exactly the user's requested format + backend requirements
    return {
        "domain": domain,
        "verdict": verdict,                     # Keep for backend compatibility
        "score": round(final_risk_100 / 100, 2), # Keep for backend compatibility (0.0 - 1.0)
        "dga_prob": round(dga_prob, 4),         # Keep for backend compatibility
        
        # User requested fields:
        "Risk Score": int(final_risk_100),
        "Label": final_label,
        "Reason": combined_reasons,
        "Final Decision Confidence": int(final_confidence)
    }

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"error": "No domain provided"}))
    else:
        result = predict_dns(sys.argv[1])
        print(json.dumps(result))

