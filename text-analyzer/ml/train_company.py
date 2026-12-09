import pandas as pd
import numpy as np
import math
import os
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

current_dir = os.path.dirname(os.path.abspath(__file__))
csv_path = os.path.join(current_dir, "company_spam_names.csv")
model_path = os.path.join(current_dir, "company_spam_model.pkl")

# ==========================================
# 1. Load Data
# ==========================================
print("Loading data...")
df = pd.read_csv(csv_path)
df["label"] = df["label"].map({"spam": 1 , "legit": 0})
df.dropna(subset=['company_name', 'label'], inplace=True)

# Data Augmentation for explicit examples
custom_data = pd.DataFrame({
    "company_name": [
        "google", "facebook", "amazon", "microsoft", "paypal", "apple", "netflix",
        "g00gle", "faceb00k", "am@zon", "micros0ft", "paypa1", "appl3", "netfl1x",
        "googIe", "g0ogle", "paypal-update", "amazon-support", "microsoft-login"
    ],
    "label": [
        0, 0, 0, 0, 0, 0, 0,
        1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1
    ]
})
df = pd.concat([df, custom_data], ignore_index=True)

# ==========================================
# 2. Feature Engineering
# ==========================================
def calculate_entropy(text):
    if not text: return 0
    entropy = 0
    for x in set(text):
        p_x = float(text.count(x)) / len(text)
        if p_x > 0: entropy += - p_x * math.log2(p_x)
    return entropy

def extract_features(name):
    name = str(name).lower()
    length = len(name)
    num_digits = sum(c.isdigit() for c in name)
    num_special = sum(not c.isalnum() for c in name)
    
    vowels = "aeiou"
    num_vowels = sum(c in vowels for c in name)
    vowel_ratio = num_vowels / length if length > 0 else 0
    
    # Specific homoglyphs that hackers use
    homoglyphs = ['0', '1', '3', '4', '5', '7', '8', '@', '!']
    num_homoglyphs = sum(c in homoglyphs for c in name)
    
    entropy = calculate_entropy(name)
    
    # Check for hyphens (common in fake domains/names)
    num_hyphens = name.count('-')
    
    # Longest contiguous sequence of digits
    import re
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

print("Extracting features...")
X_features = pd.DataFrame([extract_features(name) for name in df["company_name"]])
y = df["label"].astype(int)

# ==========================================
# 3. Train and Evaluate
# ==========================================
x_train, x_test, y_train, y_test = train_test_split(X_features, y, test_size=0.3, random_state=42, stratify=y)

model = RandomForestClassifier(n_estimators=200, max_depth=15, class_weight="balanced", random_state=42)
model.fit(x_train, y_train)

print("\nModel Evaluation:")
y_pred = model.predict(x_test)
print(classification_report(y_test, y_pred))

joblib.dump(model, model_path)
print(f"Model saved to {model_path}")

# ==========================================
# 4. Test Model
# ==========================================
def test_model(company_name):
    features = pd.DataFrame([extract_features(company_name)])
    prediction = model.predict(features)[0]
    prob = model.predict_proba(features)[0]
    
    if prediction == 1:
        print(f" '{company_name:<15}' ---> Spam  (Confidence: {prob[1]*100:.1f}%)")
    else:
        print(f" '{company_name:<15}' ---> Legit  (Confidence: {prob[0]*100:.1f}%)")

test_cases = ["google", "g00gle", "facebook", "faceb00k", "amazon", "am@zon", "microsoft", "micros0ft", "paypal", "paypa1"]
print("\n" + "-"*55)
for t in test_cases:
    test_model(t)
print("-" * 55)
