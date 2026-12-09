import sys
import json
import os
import joblib
import re
import warnings
import math
import pandas as pd

# Ignore warnings for clean output
warnings.filterwarnings('ignore')

# Paths for the model files
current_dir = os.path.dirname(os.path.abspath(__file__))
MODEL_FILE = os.path.join(current_dir, 'threat_model.pkl')
VECTORIZER_FILE = os.path.join(current_dir, 'vectorizer.pkl')
LABEL_ENCODER_FILE = os.path.join(current_dir, 'label_encoder.pkl')
COMPANY_MODEL_FILE = os.path.join(current_dir, 'company_spam_model.pkl')

def calculate_entropy(text):
    if not text: return 0
    entropy = 0
    for x in set(text):
        p_x = float(text.count(x)) / len(text)
        if p_x > 0: entropy += - p_x * math.log2(p_x)
    return entropy

def extract_company_features(name):
    name = str(name).lower()
    length = len(name)
    num_digits = sum(c.isdigit() for c in name)
    num_special = sum(not c.isalnum() for c in name)
    
    vowels = "aeiou"
    num_vowels = sum(c in vowels for c in name)
    vowel_ratio = num_vowels / length if length > 0 else 0
    
    homoglyphs = ['0', '1', '3', '4', '5', '7', '8', '@', '!']
    num_homoglyphs = sum(c in homoglyphs for c in name)
    
    entropy = calculate_entropy(name)
    num_hyphens = name.count('-')
    
    digits_runs = re.findall(r'\d+', name)
    max_digit_run = max([len(d) for d in digits_runs]) if digits_runs else 0
    
    return {
        'length': length,
        'num_digits': num_digits,
        'num_special': num_special,
        'vowel_ratio': vowel_ratio,
        'num_homoglyphs': num_homoglyphs,
        'entropy': entropy,
        'num_hyphens': num_hyphens,
        'max_digit_run': max_digit_run
    }

def clean_text(text: str) -> str:
    text = str(text).lower()
    text = re.sub(r'[^a-z\s]', ' ', text)
    text = re.sub(r'\s+', ' ', text).strip()
    return text

def predict_text(text: str, mode: str = 'auto'):
    try:
        # Check if model files exist
        if not (os.path.exists(MODEL_FILE) and os.path.exists(VECTORIZER_FILE) and os.path.exists(LABEL_ENCODER_FILE)):
            return {
                "error": "Model files not found. Please train the model first.",
                "verdict": "error",
                "score": 0
            }

        # Load threat models
        model = joblib.load(MODEL_FILE)
        vectorizer = joblib.load(VECTORIZER_FILE)
        label_encoder = joblib.load(LABEL_ENCODER_FILE)

        # Clean and vectorize text
        cleaned = clean_text(text)
        vector = vectorizer.transform([cleaned])

        # Get prediction and probabilities from threat model
        pred = model.predict(vector)
        probabilities = model.predict_proba(vector)[0]
        
        # Get labels and find index of predicted class
        labels = label_encoder.classes_
        label_idx = list(labels).index(label_encoder.inverse_transform(pred)[0])
        threat_confidence = float(probabilities[label_idx])
        threat_label = label_encoder.inverse_transform(pred)[0]
        
        # Check company model
        comp_result = None
        
        if (mode == 'company' or (mode == 'auto' and len(text.split()) <= 7 and len(text) < 60)) and os.path.exists(COMPANY_MODEL_FILE):
            company_model = joblib.load(COMPANY_MODEL_FILE)
            features = pd.DataFrame([extract_company_features(text)])
            comp_pred = company_model.predict(features)[0]
            comp_prob = company_model.predict_proba(features)[0]
            
            if comp_pred == 1:
                comp_result = {
                    "text": text,
                    "verdict": "malicious",
                    "score": round(float(comp_prob[1]), 2),
                    "confidence": round(float(comp_prob[1]), 4),
                    "label": "spam company",
                    "probabilities": {
                        "legit": round(float(comp_prob[0]), 4),
                        "spam": round(float(comp_prob[1]), 4)
                    },
                    "findings": [
                        f"ML Model classified this short text/name as 'spam company'",
                        f"Confidence: {round(comp_prob[1] * 100, 2)}%",
                        "🚨 Warning: This looks like a spam or scam company name."
                    ]
                }
            elif comp_pred == 0:
                comp_result = {
                    "text": text,
                    "verdict": "clean",
                    "score": round(1.0 - float(comp_prob[0]), 2),
                    "confidence": round(float(comp_prob[0]), 4),
                    "label": "legit company",
                    "probabilities": {
                        "legit": round(float(comp_prob[0]), 4),
                        "spam": round(float(comp_prob[1]), 4)
                    },
                    "findings": [
                        f"ML Model classified this short text/name as 'legit company'",
                        f"Confidence: {round(comp_prob[0] * 100, 2)}%",
                        "✅ No suspicious patterns detected in this name."
                    ]
                }
                
        # If explicit mode='company', return company model result immediately
        if mode == 'company' and comp_result is not None:
            return comp_result

        # Decide which result to use in auto mode
        if mode == 'auto':
            if comp_result is not None and comp_result['label'] == 'legit company' and comp_prob[0] > 0.6:
                # Highly confident it's a clean/legit company name, avoid threat model false positives
                return comp_result
            elif threat_label != 'normal' and threat_confidence > 0.35:
                # If threat model finds a high confidence threat, trust the threat model over the company spam model
                predicted_label = threat_label
                confidence = threat_confidence
            elif comp_result is not None and comp_prob[1] > 0.6:
                # If threat model says normal (or low confidence), use the company model result if available (spam company)
                return comp_result
            else:
                predicted_label = threat_label
                confidence = threat_confidence
        else: # mode == 'text' or company model not available
            predicted_label = threat_label
            confidence = threat_confidence
            
        # Map label to verdict and calculate score (for threat model result)
        normal_prob = float(probabilities[list(labels).index('normal')])
        
        # Logic to minimize False Positives
        if predicted_label != 'normal' and confidence < 0.60 and normal_prob > 0.25:
            # If not very confident and normal probability is significant, downgrade to clean
            verdict = 'clean'
            score = 0.3 # Low risk
            predicted_label = 'normal (uncertain)'
        elif predicted_label == 'normal':
            verdict = 'clean'
            score = 1.0 - confidence # Low score for normal
        elif predicted_label in ['phishing', 'abuse']:
            verdict = 'suspicious'
            score = 0.4 + (confidence * 0.3) # 0.4 to 0.7
        else: # threat, hacking
            verdict = 'malicious'
            score = 0.7 + (confidence * 0.3) # 0.7 to 1.0

        # Create response object
        result = {
            "text": text,
            "verdict": verdict,
            "score": round(score, 2),
            "confidence": round(confidence, 4),
            "label": predicted_label,
            "probabilities": {
                labels[i]: round(float(probabilities[i]), 4) for i in range(len(labels))
            },
            "findings": [
                f"ML Model classified this text as '{predicted_label}'",
                f"Confidence: {round(confidence * 100, 2)}%"
            ]
        }

        # Add specific findings based on label
        if predicted_label == 'phishing':
            result["findings"].append("🚨 Warning: This text looks like a phishing or scam attempt.")
        elif predicted_label == 'threat':
            result["findings"].append("🚨 Warning: This text contains direct threats or extortion.")
        elif predicted_label == 'hacking':
            result["findings"].append("🚨 Warning: This text relates to hacking or cyber-attacks.")
        elif predicted_label == 'abuse':
            result["findings"].append("⚠️ Warning: This text contains abusive or insulting language.")

        return result

    except Exception as e:
        return {
            "error": str(e),
            "verdict": "error",
            "score": 0
        }

if __name__ == '__main__':
    mode = 'auto'
    if len(sys.argv) < 2:
        test_text = "Urgent: Your account is locked. Click here to verify your identity."
    else:
        test_text = sys.argv[1]
        if len(sys.argv) >= 3:
            mode = sys.argv[2]

    result = predict_text(test_text, mode)
    print(json.dumps(result, indent=2))
