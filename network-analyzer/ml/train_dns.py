import pandas as pd
import numpy as np
import math
import joblib
import os
import re
import tldextract
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier, VotingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, recall_score, f1_score
from collections import Counter

# ─── Feature Engineering ─────────────────────────────────────────────────────

def calculate_entropy(text):
    """Shannon entropy to measure randomness of a string."""
    if not text or len(text) == 0:
        return 0.0
    probs = [n / len(text) for n in Counter(text).values()]
    return -sum(p * math.log2(p) for p in probs)

def ngram_entropy(text, n=2):
    """N-gram based entropy for detecting DGA patterns."""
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
    """
    Extract a rich set of lexical features from a domain name.
    These features are designed to distinguish DGA from legitimate domains.
    """
    domain = str(domain).lower().strip()

    # Remove protocol if present
    domain = re.sub(r'^https?://', '', domain).split('/')[0]

    ext = tldextract.extract(domain)
    sld  = ext.domain if ext.domain else domain
    tld  = ext.suffix  if ext.suffix  else ''
    full = f"{sld}.{tld}" if tld else sld

    sld_len = len(sld) if sld else 1

    # --- Core lexical features ---
    f1_sld_length     = sld_len
    f2_entropy        = calculate_entropy(sld)
    f3_bigram_entropy = ngram_entropy(sld, 2)
    f4_digit_count    = sum(c.isdigit() for c in sld)
    f5_hyphen_count   = sld.count('-')
    f6_vowel_ratio    = sum(c in 'aeiou' for c in sld) / sld_len
    f7_digit_ratio    = f4_digit_count / sld_len
    f8_consonant_ratio = sum(c.isalpha() and c not in 'aeiou' for c in sld) / sld_len

    # --- Pattern features ---
    # Consecutive consonants (DGA domains often have long consonant runs)
    consonant_runs = re.findall(r'[^aeiou0-9\-\.]+', sld)
    f9_max_consonant_run = max((len(r) for r in consonant_runs), default=0)

    # Repeated character patterns
    f10_unique_char_ratio = len(set(sld)) / sld_len if sld_len > 0 else 0

    # Number of subdomains (more subdomains can indicate DGA)
    parts = domain.split('.')
    f11_subdomain_count = max(0, len(parts) - 2)

    # Full domain length
    f12_full_length = len(full)

    # Ratio of digits in the full domain
    f13_full_digit_ratio = sum(c.isdigit() for c in full) / len(full) if full else 0

    # Known word presence (legit domains often contain real words)
    f14_has_known_word = int(any(w in sld for w in COMMON_LEGIT_WORDS))

    # TLD is common
    f15_common_tld = int(tld.lower() in COMMON_TLD_LEGIT)

    # Starts or ends with digit
    f16_starts_with_digit = int(sld[0].isdigit()) if sld else 0
    f17_ends_with_digit   = int(sld[-1].isdigit()) if sld else 0

    # Longest repeated substring (DGA often lacks repeating structures)
    # Simple approximation: max frequency of any 3-gram
    trigrams = [sld[i:i+3] for i in range(len(sld)-2)] if len(sld) >= 3 else []
    trigram_counts = Counter(trigrams)
    f18_max_trigram_freq = max(trigram_counts.values(), default=0)

    # Hex-like patterns (common in some DGA families)
    f19_hex_ratio = len(re.findall(r'[0-9a-f]', sld)) / sld_len if sld_len > 0 else 0

    # Special characters ratio (excluding hyphens)
    f20_special_ratio = sum(not c.isalnum() and c != '-' for c in sld) / sld_len if sld_len > 0 else 0

    return [
        f1_sld_length,
        f2_entropy,
        f3_bigram_entropy,
        f4_digit_count,
        f5_hyphen_count,
        f6_vowel_ratio,
        f7_digit_ratio,
        f8_consonant_ratio,
        f9_max_consonant_run,
        f10_unique_char_ratio,
        f11_subdomain_count,
        f12_full_length,
        f13_full_digit_ratio,
        f14_has_known_word,
        f15_common_tld,
        f16_starts_with_digit,
        f17_ends_with_digit,
        f18_max_trigram_freq,
        f19_hex_ratio,
        f20_special_ratio
    ]

FEATURE_NAMES = [
    'sld_length', 'entropy', 'bigram_entropy', 'digit_count', 'hyphen_count',
    'vowel_ratio', 'digit_ratio', 'consonant_ratio', 'max_consonant_run',
    'unique_char_ratio', 'subdomain_count', 'full_length', 'full_digit_ratio',
    'has_known_word', 'common_tld', 'starts_with_digit', 'ends_with_digit',
    'max_trigram_freq', 'hex_ratio', 'special_ratio'
]

# ─── Training ─────────────────────────────────────────────────────────────────

def train_model():
    base_path  = os.path.dirname(os.path.abspath(__file__))
    data_path  = os.path.join(base_path, 'dga_data.csv')
    model_path = os.path.join(base_path, 'dns_model.pkl')

    print("Loading dataset...")
    df = pd.read_csv(data_path)
    print(f"  Total rows: {len(df)}")
    print(f"  Columns: {df.columns.tolist()}")
    print(f"  Label distribution:\n{df['isDGA'].value_counts()}\n")

    # Map labels robustly
    label_map = {'legit': 0, 'dga': 1}
    df['label'] = df['isDGA'].str.strip().str.lower().map(label_map)
    df = df.dropna(subset=['label'])
    df['label'] = df['label'].astype(int)

    print(f"After cleaning — DGA: {(df['label']==1).sum()}, Legit: {(df['label']==0).sum()}")

    # Balance dataset: up to 50k per class to avoid class imbalance
    max_per_class = 50_000
    dga_df   = df[df['label'] == 1].sample(min(max_per_class, (df['label']==1).sum()), random_state=42)
    legit_df = df[df['label'] == 0].sample(min(max_per_class, (df['label']==0).sum()), random_state=42)
    df_balanced = pd.concat([dga_df, legit_df]).sample(frac=1, random_state=42).reset_index(drop=True)

    print(f"Balanced dataset — DGA: {(df_balanced['label']==1).sum()}, Legit: {(df_balanced['label']==0).sum()}")

    print("\nExtracting features (this may take a minute)...")
    X = np.array([extract_features(h) for h in df_balanced['host']])
    y = df_balanced['label'].values

    print(f"Feature matrix shape: {X.shape}")

    print("\nSplitting data...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("Training Random Forest Classifier...")
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_leaf=3,
        max_features='sqrt',
        class_weight='balanced',
        random_state=42,
        n_jobs=-1
    )

    rf.fit(X_train, y_train)

    print("\nEvaluating model...")
    y_pred = rf.predict(X_test)

    acc    = accuracy_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1     = f1_score(y_test, y_pred)

    print(f"\n{'='*50}")
    print(f"  Accuracy : {acc:.4f}")
    print(f"  Recall   : {recall:.4f}  (DGA detection rate)")
    print(f"  F1 Score : {f1:.4f}")
    print(f"{'='*50}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Legit', 'DGA']))

    # Feature importance
    importances = rf.feature_importances_
    top_features = sorted(zip(FEATURE_NAMES, importances), key=lambda x: -x[1])[:5]
    print("\nTop 5 Most Important Features:")
    for name, imp in top_features:
        print(f"  {name:25s}: {imp:.4f}")

    print(f"\nSaving model to {model_path}...")
    joblib.dump({
        'model': rf,
        'feature_names': FEATURE_NAMES
    }, model_path)
    print("[OK] Model saved successfully!")

    # Quick sanity predictions
    print("\n--- Sanity Check Predictions ---")
    test_domains = [
        'google.com', 'facebook.com', 'amazon.com',
        'xkd73hf92.com', 'ab3kf9dk2l.net', 'rnsf83hd.xyz',
        'zyg7fkdls92nf.com', 'paypal.com', 'microsoft.com'
    ]
    for d in test_domains:
        feats = np.array([extract_features(d)])
        pred  = rf.predict(feats)[0]
        prob  = rf.predict_proba(feats)[0]
        label = "[DGA]" if pred == 1 else "[Legit]"
        print(f"  {d:35s} -> {label}  (conf: {prob[pred]:.3f})")


if __name__ == "__main__":
    train_model()
