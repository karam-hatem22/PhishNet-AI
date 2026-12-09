import re
import math
import numpy as np
import difflib
from urllib.parse import urlparse, parse_qs
import tldextract
from sklearn.base import BaseEstimator, TransformerMixin

FEATURE_NAMES = [
    'url_length',
    'domain_length',
    'num_dots',
    'num_hyphens',
    'num_digits',
    'digit_ratio',
    'has_ip',
    'has_at_symbol',
    'num_subdomains',
    'suspicious_tld',
    'url_entropy',
    'path_depth',
    'is_trusted_domain',
    'brand_as_root_domain',
    'brand_in_wrong_position',
    'brand_similarity_score',
    'is_punycode',
    'subdomain_abuse',
    'is_trusted_tld',             # .edu, .gov, .ac etc.
    'keyword_in_domain',          # Highly suspicious
    'keyword_in_path',            # Normal for many sites
    'is_institutional',           # Combination of TLD and structure
    
    'suspicious_keyword_count',
    'consecutive_chars'
]

TARGET_BRANDS = [
    'paypal', 'apple', 'amazon', 'google', 'microsoft', 'facebook',
    'instagram', 'twitter', 'linkedin', 'netflix', 'github', 'binance',
    'coinbase', 'outlook', 'icloud', 'whatsapp', 'snapchat', 'tiktok',
    'wellsfargo', 'chase', 'bankofamerica', 'citibank', 'visa', 'mastercard',
    'steam', 'discord', 'roblox', 'mediafire', 'mega', 'telegram', 'dropbox'
]

TRUSTED_DOMAINS = [
    'paypal.com', 'google.com', 'microsoft.com', 'facebook.com',
    'amazon.com', 'apple.com', 'github.com', 'linkedin.com',
    'netflix.com', 'instagram.com', 'twitter.com', 'whatsapp.com',
    'microsoftonline.com', 'live.com', 'bing.com', 'yahoo.com'
]

# Managed TLDs that are hard for attackers to get
TRUSTED_TLDS = [
    'edu', 'gov', 'mil', 'ac.uk', 'edu.eg', 'gov.eg', 'ac.ae', 'edu.sa', 'org'
]

SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'update', 'secure', 'account', 'password',
    'billing', 'signin', 'credential', 'support', 'recovery',
    'webscr', 'ebayisapi', 'cmd', 'bin', 'wallet', 'crypto', 'bonus',
    'free', 'gift', 'prize', 'claim', 'dispute', 'blocked', 'locked'
]

def _shannon_entropy(text):
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())

def get_similarity(s1, s2):
    return difflib.SequenceMatcher(None, s1, s2).ratio()

def extract_features(url):
    url = str(url).strip().lower()
    features = {name: 0 for name in FEATURE_NAMES}

    try:
        if '://' not in url:
            url = 'http://' + url

        parsed = urlparse(url)
        ext = tldextract.extract(url)

        domain = ext.domain
        suffix = ext.suffix
        subdomain = ext.subdomain
        full_domain = f"{domain}.{suffix}"
        clean_url = re.sub(r'^https?://', '', url)

        # 1. Basic Features
        features['url_length'] = len(clean_url)
        features['num_dots'] = clean_url.count('.')
        features['num_hyphens'] = clean_url.count('-')
        features['num_digits'] = sum(c.isdigit() for c in clean_url)
        features['digit_ratio'] = features['num_digits'] / max(len(clean_url), 1)
        features['has_ip'] = 1 if re.search(r'\d+\.\d+\.\d+\.\d+', clean_url) else 0
        features['has_at_symbol'] = 1 if '@' in clean_url else 0
        features['domain_length'] = len(domain)
        features['num_subdomains'] = len([x for x in subdomain.split('.') if x])

        # 2. TLD Analysis
        bad_tlds = ['tk', 'ml', 'ga', 'cf', 'xyz', 'ru', 'cn', 'top', 'info', 'loan', 'win', 'club', 'pw', 'date']
        features['suspicious_tld'] = 1 if suffix in bad_tlds else 0
        features['is_trusted_tld'] = 1 if any(suffix == tld or suffix.endswith('.' + tld) for tld in TRUSTED_TLDS) else 0
        
        features['url_entropy'] = _shannon_entropy(clean_url)
        
        path_parts = [p for p in parsed.path.split('/') if p]
        features['path_depth'] = len(path_parts)

        # 3.Domain Intelligence
        features['is_trusted_domain'] = 1 if full_domain in TRUSTED_DOMAINS else 0
        features['brand_as_root_domain'] = 1 if domain in TARGET_BRANDS else 0
        
        # Brand in wrong position
        features['brand_in_wrong_position'] = 1 if any(
            brand in clean_url and brand != domain
            for brand in TARGET_BRANDS
        ) else 0

        # Similarity check
        max_sim = 0
        for brand in TARGET_BRANDS:
            sim = get_similarity(domain, brand)
            if sim > max_sim:
                max_sim = sim
        
        if max_sim > 0.7 and max_sim < 1.0:
            features['brand_similarity_score'] = max_sim
        else:
            features['brand_similarity_score'] = 0

        features['is_punycode'] = 1 if 'xn--' in clean_url else 0
        features['subdomain_abuse'] = 1 if any(brand in subdomain for brand in TARGET_BRANDS) and domain not in TARGET_BRANDS else 0

        # 4. Contextual Keyword Analysis
        kw_in_dom = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in domain or kw in subdomain)
        kw_in_path = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in parsed.path or kw in parsed.query)
        
        
        if features['is_trusted_tld'] == 1:
           
            features['keyword_in_domain'] = kw_in_dom
            features['keyword_in_path'] = kw_in_path * 0.1 # Heavily de-weight
            features['suspicious_keyword_count'] = kw_in_dom + (kw_in_path * 0.2)
            
            
            if domain.endswith('univ') or domain.endswith('edu') or 'academy' in domain or suffix.startswith('edu') or suffix.startswith('gov'):
                features['is_institutional'] = 1
                # Negative score for dots if institutional (compensate for complex structures)
                features['num_dots'] = max(0, features['num_dots'] - 2) 
        else:
            features['keyword_in_domain'] = kw_in_dom
            features['keyword_in_path'] = kw_in_path
            features['suspicious_keyword_count'] = kw_in_dom + kw_in_path
            features['is_institutional'] = 0

        # Lexical Logic
        if re.search(r'(.)\1{3,}', clean_url):
            features['consecutive_chars'] = 1

    except:
        pass

    return [features[name] for name in FEATURE_NAMES]

class URLFeatureExtractor(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return np.array([extract_features(url) for url in X], dtype=float)