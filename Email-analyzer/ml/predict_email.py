import sys
import json
import os
import joblib
import re
import warnings

# Ignore warnings for clean output
warnings.filterwarnings('ignore')

# Paths for the model files
current_dir = os.path.dirname(os.path.abspath(__file__))
MODEL_FILE = os.path.join(current_dir, 'spam_model.pkl')
VECTORIZER_FILE = os.path.join(current_dir, 'vectorizer.pkl')
LABEL_ENCODER_FILE = os.path.join(current_dir, 'label_encoder.pkl')

# ── Spam / Phishing keyword patterns ─────────────────────────
SPAM_PATTERNS = [
    # Urgency & pressure
    r'\burgent\b', r'\bimmediately\b', r'\bact\s*now\b', r'\blimited\s*time\b',
    r'\bexpir(e|es|ed|ing)\b', r'\bsuspend(ed)?\b', r'\block(ed)?\b',
    r'\bverif(y|ication)\b', r'\bconfirm\b',
    # Prize & money scams
    r'\bwinner\b', r'\bwon\b', r'\bprize\b', r'\breward\b', r'\bcongratulations\b',
    r'\bclaim\b', r'\bfree\b', r'\bcash\b', r'\blottery\b', r'\binheritance\b',
    r'\bmillion\b', r'\b\$\d[\d,]*\b',
    # Credential harvesting
    r'\bpassword\b', r'\bcredit\s*card\b', r'\bbank\s*detail\b', r'\bbank\s*account\b',
    r'\bsocial\s*security\b', r'\bssn\b', r'\bcvv\b', r'\bpin\s*code\b',
    r'\bfull\s*name\b', r'\bphone\s*number\b',
    # Action lures
    r'\bclick\s*(here|below|this|the)\b', r'\bopen\s*(the\s*)?link\b',
    r'\blog\s*in\b', r'\bsign\s*in\b', r'\breset\b', r'\bupdate\s*(your)?\b',
    r'\breply\s*with\b', r'\bsubmit\b',
    # Spoofed sender cues
    r'\bsupport\s*team\b', r'\bcustomer\s*service\b', r'\bhelp\s*desk\b',
    r'\bsecurity\s*team\b', r'\bclaims?\s*department\b',
]

SPOOFED_DOMAIN_PATTERNS = [
    # Digits replacing letters (typosquatting)
    r'[a-z]+[0-9]+[a-z]*\.(com|net|org|info|xyz)',
    # Excessively long subdomains
    r'(\w+\.){3,}\w+\.\w+',
    # Known brand misspellings
    r'(paypa[l1]|micr[o0]soft|g[o0]{2}gle|app[l1]e|amaz[o0]n|faceb[o0]{2}k)',
]


def clean_text(text: str) -> str:
    text = str(text).lower()
    text = re.sub(r'[^a-z\s]', ' ', text)
    text = re.sub(r'\s+', ' ', text).strip()
    return text


def compute_keyword_score(text: str) -> float:
    """Score 0-1 based on how many spam/phishing patterns appear in the raw text."""
    text_lower = text.lower()
    hits = sum(1 for p in SPAM_PATTERNS if re.search(p, text_lower))
    domain_hits = sum(1 for p in SPOOFED_DOMAIN_PATTERNS if re.search(p, text_lower))
    # Normalize: 3+ keyword hits → 1.0
    keyword_score = min(hits / 3.0, 1.0)
    domain_score = min(domain_hits, 1.0)
    return min(keyword_score * 0.7 + domain_score * 0.3, 1.0)


def predict_email(text: str):
    try:
        # Check if model files exist
        if not (os.path.exists(MODEL_FILE) and os.path.exists(VECTORIZER_FILE) and os.path.exists(LABEL_ENCODER_FILE)):
            return {
                "error": "Model files not found. Please train the model first.",
                "verdict": "error",
                "score": 0
            }

        # Load models
        model = joblib.load(MODEL_FILE)
        vectorizer = joblib.load(VECTORIZER_FILE)
        label_encoder = joblib.load(LABEL_ENCODER_FILE)

        # Clean and vectorize text
        cleaned = clean_text(text)
        vector = vectorizer.transform([cleaned])

        # Get prediction and probabilities
        pred = model.predict(vector)
        probabilities = model.predict_proba(vector)[0]

        # Get labels
        labels = label_encoder.classes_
        predicted_label = label_encoder.inverse_transform(pred)[0]  # 'ham' or 'spam'

        # Get spam probability directly
        spam_idx = list(labels).index('spam')
        ham_idx = list(labels).index('ham')
        ml_spam_prob = float(probabilities[spam_idx])
        ml_ham_prob = float(probabilities[ham_idx])

        # Compute keyword-based score from the raw text
        keyword_score = compute_keyword_score(text)

        # ── Hybrid decision: ML + Keywords ───────────────────────
        # Combine ML spam probability with keyword score
        # This lets the model "understand" patterns even on unseen text
        combined_score = (ml_spam_prob * 0.6) + (keyword_score * 0.4)

        # Decision thresholds
        if combined_score >= 0.40:
            final_label = 'spam'
            confidence = min(combined_score + 0.1, 1.0)  # boost confidence slightly
        elif ml_spam_prob >= 0.50:
            # ML alone is confident
            final_label = 'spam'
            confidence = ml_spam_prob
        else:
            final_label = 'ham'
            confidence = ml_ham_prob

        # Map to verdict and score
        if final_label == 'ham':
            verdict = 'clean'
            score = combined_score  # Low score for clean
        else:
            verdict = 'malicious'
            score = max(combined_score, ml_spam_prob)  # High score for spam

        # Build findings list
        findings = [
            f"ML Model classified this email as '{final_label}'",
            f"ML Confidence: {round(ml_spam_prob * 100, 2)}% spam / {round(ml_ham_prob * 100, 2)}% ham",
            f"Keyword Analysis Score: {round(keyword_score * 100, 2)}%",
            f"Combined Risk Score: {round(combined_score * 100, 2)}%"
        ]

        if final_label == 'spam':
            findings.append("🚨 Warning: This email looks like a phishing or spam attempt.")

        if keyword_score > 0.3:
            hit_patterns = [p for p in SPAM_PATTERNS if re.search(p, text.lower())]
            if hit_patterns:
                findings.append(f"⚠️ Detected {len(hit_patterns)} suspicious keyword pattern(s)")

        # Create response object
        result = {
            "prediction": "phishing" if final_label == 'spam' else "safe",
            "confidence": round(confidence, 4),
            "verdict": verdict,
            "score": round(score, 2),
            "findings": findings
        }

        return result

    except Exception as e:
        return {
            "error": str(e),
            "verdict": "error",
            "score": 0
        }


if __name__ == '__main__':
    # Read from stdin if piped, otherwise from command line args
    if not sys.stdin.isatty():
        test_text = sys.stdin.read().strip()
    elif len(sys.argv) >= 2:
        test_text = sys.argv[1]
    else:
        test_text = "Urgent: Your account is locked. Click here to verify your identity."

    result = predict_email(test_text)
    print(json.dumps(result, indent=2))
