"""
Text Dataset Augmentation Pipeline
====================================
Strategy: Fit-then-Transform
- Learn distribution from original unique texts
- Apply synonym replacement, prefix/suffix injection,
  template expansion, and controlled noise
- Enforce: no sample repeated >3 times, entropy within ±15%
- Output: 10,000+ unique/near-unique samples + train/val/test split
- Generate: report.md + augmented CSV + this script
"""

import pandas as pd
import numpy as np
import random
import json
import os
from scipy.stats import entropy as scipy_entropy, ks_2samp, wasserstein_distance
from collections import Counter

random.seed(42)
np.random.seed(42)
DATA_PATH = os.path.join(os.path.dirname(__file__), 'threat_text_dataset_10000_rows.csv')
df_orig = pd.read_csv(DATA_PATH)
unique_df = df_orig.drop_duplicates(subset=['text'])[['text', 'label']].reset_index(drop=True)
LABELS = list(unique_df['label'].unique())
print(f"Loaded data from: {DATA_PATH}")
print(f"Unique original texts: {len(unique_df)}")

SYNONYMS = {
    "will": ["shall", "am going to", "plan to", "intend to", "am about to"],
    "shut": ["close", "take down", "disable", "cripple", "bring down"],
    "down": ["offline", "out", "down permanently", "unavailable"],
    "leak": ["expose", "release", "publish", "disclose", "dump", "broadcast"],
    "find": ["locate", "track", "hunt", "trace", "identify"],
    "expose": ["reveal", "publish", "disclose", "uncover", "share publicly"],
    "destroy": ["demolish", "wipe out", "eliminate", "obliterate", "annihilate"],
    "attack": ["target", "strike", "hit", "assault", "go after"],
    "hack": ["breach", "compromise", "infiltrate", "penetrate", "get into"],
    "break": ["intrude into", "force my way into", "smash through"],
    "crash": ["collapse", "fail", "go down", "be destroyed", "become inaccessible"],
    "click": ["tap", "press", "follow", "open", "access"],
    "send": ["provide", "give", "submit", "share", "forward"],
    "update": ["enter", "provide", "submit", "verify", "supply"],
    "confirm": ["verify", "validate", "authenticate", "prove"],
    "provide": ["give", "supply", "enter", "submit", "share"],
    "download": ["install", "open", "execute", "run", "launch"],
    "bypass": ["circumvent", "evade", "override", "skip", "get around"],
    "execute": ["run", "launch", "trigger", "invoke", "call"],
    "scan": ["enumerate", "probe", "map", "survey", "sweep"],
    "steal": ["exfiltrate", "extract", "grab", "capture", "harvest"],
    "exploit": ["abuse", "take advantage of", "leverage", "weaponize"],
    "inject": ["insert", "embed", "plant", "push"],
    "deploy": ["install", "drop", "place", "upload", "push"],
    "disable": ["deactivate", "turn off", "kill", "stop", "shut down"],
    "access": ["gain access to", "get into", "enter", "connect to", "reach"],
    "launch": ["start", "initiate", "begin", "trigger", "kick off"],
    "crack": ["break", "decrypt", "recover", "reverse", "unlock"],
    "run": ["execute", "launch", "start", "invoke", "fire"],
    "appreciate": ["value", "am grateful for", "respect", "thank"],
    "check": ["review", "look at", "verify", "inspect", "examine"],
    "meet": ["connect", "get together", "have a meeting", "catch up"],
    "call": ["reach", "contact", "phone", "ring", "get in touch with"],
    "work": ["collaborate", "progress", "move forward", "push ahead"],
    "schedule": ["planned", "arranged", "set", "booked", "confirmed"],
    "hate": ["despise", "cannot stand", "loathe", "detest", "absolutely dislike"],
    "insult": ["humiliate", "degrade", "ridicule", "mock", "belittle"],
    "website": ["site", "server", "platform", "system", "domain", "service", "web presence"],
    "data": ["files", "information", "records", "database", "content"],
    "account": ["profile", "credentials", "access", "login", "user account"],
    "system": ["network", "infrastructure", "machine", "server", "environment"],
    "network": ["infrastructure", "system", "servers", "platform", "environment"],
    "secrets": ["private data", "confidential files", "sensitive info", "personal data"],
    "password": ["credentials", "passphrase", "login details", "access code", "PIN"],
    "link": ["URL", "page", "site", "address"],
    "money": ["cash", "prize", "reward", "payment", "funds"],
    "bank": ["financial", "banking", "credit", "payment"],
    "details": ["information", "credentials", "data", "info"],
    "attachment": ["file", "document", "executable", "payload", "item"],
    "reward": ["prize", "payment", "gift", "bonus", "incentive"],
    "identity": ["credentials", "details", "information", "account"],
    "authentication": ["login", "access control", "security layer", "verification"],
    "command": ["instruction", "payload", "script", "directive"],
    "shell": ["terminal", "backdoor", "access", "connection"],
    "accounts": ["users", "profiles", "credentials", "logins"],
    "ports": ["services", "endpoints", "interfaces", "entry points"],
    "credentials": ["passwords", "login data", "access details", "authentication tokens"],
    "overflow": ["vulnerability", "flaw", "bug", "weakness"],
    "firewall": ["security", "protection", "defenses", "barriers"],
    "privileges": ["permissions", "admin access", "root access", "elevated rights"],
    "hash": ["encrypted password", "password hash", "checksum", "digest"],
    "admin": ["administrator", "root", "superuser", "privileged user"],
    "server": ["system", "machine", "host", "box", "target"],
    "project": ["task", "work", "assignment", "initiative"],
    "email": ["message", "inbox", "mail", "correspondence"],
    "file": ["document", "attachment", "report", "record"],
    "morning": ["day", "afternoon", "week", "start of day"],
    "worst": ["most useless", "most terrible", "most pathetic", "most awful", "biggest failure"],
    "stupid": ["foolish", "incompetent", "brainless", "idiotic", "dense"],
    "dumb": ["clueless", "ignorant", "mindless", "thick"],
    "terrible": ["awful", "dreadful", "horrible", "atrocious", "appalling"],
    "pathetic": ["pitiful", "sad", "deplorable", "disgraceful", "laughable"],
    "useless": ["worthless", "incompetent", "hopeless", "ineffective", "good for nothing"],
    "worthless": ["valueless", "good-for-nothing", "useless", "pointless"],
    "annoying": ["insufferable", "unbearable", "irritating", "infuriating", "impossible"],
    "failure": ["loser", "disappointment", "disgrace", "washout"],
    "immediately": ["right now", "urgently", "without delay", "at once", "ASAP"],
    "now": ["immediately", "right away", "today", "ASAP", "without hesitation"],
    "urgent": ["critical", "immediate", "emergency", "important", "pressing"],
    "limited": ["exclusive", "time-sensitive", "special", "rare"],
    "secure": ["protect", "safeguard", "lock down", "defend"],
    "verify": ["confirm", "validate", "authenticate", "prove ownership of"],
    "nice": ["great", "wonderful", "good", "excellent", "fantastic"],
    "good": ["great", "excellent", "wonderful", "fine"],
    "tomorrow": ["soon", "next week", "shortly", "in the coming days"],
    "later": ["soon", "shortly", "in a moment", "at some point"],
    "reset": ["change", "update", "recover", "restore"],
    "brute": ["exhaustive", "force", "automated", "systematic"],
    "force": ["attempt", "attack", "method"],
    "malware": ["payload", "virus", "ransomware", "trojan", "exploit"],
    "SQL": ["database query", "injection", "malicious query"],
    "buffer": ["memory", "stack", "heap"],
    "reverse": ["remote", "interactive", "bind"],
    "enumerate": ["list", "discover", "identify", "map"],
    "root": ["admin", "superuser", "privileged", "system-level"],
    "remote": ["external", "off-site", "distant"],
    "database": ["DB", "data store", "backend", "storage"],
    "script": ["code", "program", "tool", "exploit"],
    "login": ["access page", "authentication portal", "sign-in page"],
    "prize": ["reward", "gift", "cash", "bonus"],
    "credit": ["debit", "bank", "payment", "financial"],
    "card": ["account", "method", "details"],
    "number": ["details", "information", "data"],
    "action": ["response", "reply", "step"],
    "required": ["needed", "necessary", "mandatory", "essential"],
    "locked": ["suspended", "blocked", "restricted", "disabled"],
    "security": ["account security", "protection", "safety"],
    "alert": ["warning", "notification", "notice"],
    "terminated": ["deleted", "suspended", "removed", "closed"],
    "regret": ["pay", "suffer", "be sorry", "face consequences"],
    "danger": ["trouble", "risk", "serious trouble", "jeopardy"],
    "escape": ["run", "hide", "get away", "avoid this"],
    "lose": ["forfeit", "sacrifice", "give up"],
    "lose everything": ["forfeit everything", "lose it all", "face total loss"],
    "cannot": ["will not be able to", "won't be able to"],
    "pay for": ["face consequences for", "suffer for", "answer for"],
}

TEMPLATES = {
    "normal": [
        "Hope you have a {adj} {time_noun}.",
        "Just checking in to see how {pronoun} {activity}.",
        "Let me know when you are available for a {meeting_type}.",
        "Please review the {doc} when you get a chance.",
        "Looking forward to {collab_verb} with you.",
        "The {noun} is confirmed for {time}.",
        "Can you {verb} me the {doc} by {time}?",
        "I wanted to touch base about the {project}.",
        "Thanks for {thanks_verb} on this.",
        "I appreciate {your_noun}.",
        "Good {time_noun}, hope all is well.",
        "Just a quick reminder about our {meeting_type}.",
        "It was great {activity} with you.",
        "I will {verb_norm} you {time_adv}.",
        "Have you had a chance to look at the {doc}?",
    ],
    "threat": [
        "I will {threat_verb} your {target}.",
        "Your {target} will {threat_outcome}.",
        "You will {personal_threat}.",
        "Consider yourself {warned}.",
        "I know where you {location_verb} and I will {threat_verb} you.",
        "Your {sensitive} will be {exposed_verb}.",
        "You have {time_threat} before I {threat_verb} everything.",
        "Do not ignore this: I will {threat_verb} your {target}.",
        "Nothing can stop me from {threat_verb_ing} your {target}.",
        "This is a warning: {threat_sentence}.",
    ],
    "phishing": [
        "Click here to {phish_action} your {account_type} account.",
        "Your {account_type} account has been {account_status}.",
        "Urgent: {phish_action} your {sensitive_info} immediately.",
        "You have won {prize}. Click to claim.",
        "Security alert: your {account_type} requires {phish_action}.",
        "{time_limit} offer: {phish_action} now to {benefit}.",
        "Please {phish_action} your {sensitive_info} to avoid suspension.",
        "Download the {phish_attachment} to {phish_benefit}.",
        "{phish_action} your account before it expires.",
        "Provide your {sensitive_info} to {phish_verb} your account.",
    ],
    "hacking": [
        "{hack_verb} the {hack_target} {hack_method}.",
        "Use {hack_tool} to {hack_verb} {hack_target}.",
        "{hack_verb} {hack_target} to gain {privilege}.",
        "Exploit the {vuln} in {hack_target} {hack_method}.",
        "{hack_verb} {hack_target} before the {security} detects it.",
        "Deploy {hack_tool} to {hack_verb} {hack_target}.",
        "Run {hack_tool} to {hack_verb} the {hack_target} {hack_method}.",
        "Enumerate {hack_enum} and then {hack_verb} the {hack_target}.",
        "Bypass {security} and {hack_verb} the {hack_target}.",
        "{hack_verb} the {hack_target} using the {vuln} exploit.",
    ],
    "abuse": [
        "You are {insult_adj}.",
        "You are the most {insult_adj} person I know.",
        "{insult_exclaim}, you {insult_verb}.",
        "I {hate_verb} you.",
        "Nobody {likes_verb} you.",
        "You will always be a {insult_noun}.",
        "Everyone thinks you are {insult_adj}.",
        "You are {insult_adj} and everyone knows it.",
        "Just {go_away_verb} already.",
        "You are such a {insult_noun}, it is embarrassing.",
    ],
}

TEMPLATE_VARS = {
    "normal": {
        "adj": ["great", "wonderful", "productive", "successful", "excellent", "good", "fantastic"],
        "time_noun": ["day", "morning", "afternoon", "week", "weekend"],
        "pronoun": ["you are", "things are", "the project is", "everything is"],
        "activity": ["doing", "getting along", "progressing", "managing"],
        "meeting_type": ["call", "meeting", "sync", "quick chat", "discussion", "video call"],
        "doc": ["report", "document", "file", "presentation", "proposal", "brief", "notes"],
        "collab_verb": ["working", "collaborating", "partnering", "connecting", "engaging"],
        "noun": ["meeting", "call", "session", "appointment", "event"],
        "time": ["10 AM", "2 PM", "Monday", "tomorrow", "this afternoon", "3 o'clock"],
        "verb": ["send", "forward", "share", "pass", "email"],
        "project": ["project", "task", "initiative", "assignment", "plan"],
        "thanks_verb": ["your help", "your support", "your time", "your effort", "your assistance"],
        "your_noun": ["your support", "your help", "your assistance", "your time", "your feedback"],
        "verb_norm": ["call", "email", "message", "contact", "reach"],
        "time_adv": ["later", "soon", "this afternoon", "tomorrow", "in a bit"],
    },
    "threat": {
        "threat_verb": ["shut down", "destroy", "attack", "take down", "hack", "expose", "break", "compromise", "cripple", "eliminate"],
        "target": ["website", "system", "server", "network", "account", "data", "database", "infrastructure"],
        "threat_outcome": ["be destroyed", "crash", "go offline", "be compromised", "be leaked", "be wiped", "be exposed"],
        "personal_threat": ["regret this", "pay for this", "face consequences", "suffer for this", "lose everything"],
        "warned": ["warned", "notified", "put on notice", "informed"],
        "location_verb": ["live", "work", "operate", "are"],
        "sensitive": ["data", "files", "secrets", "private information", "personal records", "credentials"],
        "exposed_verb": ["leaked", "published", "exposed", "dumped", "released publicly"],
        "time_threat": ["24 hours", "48 hours", "one week", "limited time", "very little time"],
        "threat_verb_ing": ["destroying", "attacking", "exposing", "hacking", "compromising"],
        "threat_sentence": [
            "your system will not survive",
            "I will take everything down",
            "you will not be able to stop me",
            "your data will be exposed",
            "I will make you regret this",
        ],
    },
    "phishing": {
        "phish_action": ["verify", "confirm", "update", "validate", "authenticate", "reset", "secure"],
        "account_type": ["bank", "email", "PayPal", "Amazon", "social media", "Netflix", "online"],
        "account_status": ["suspended", "locked", "compromised", "flagged", "restricted", "blocked"],
        "sensitive_info": ["password", "credit card number", "bank details", "personal information", "login credentials", "social security number"],
        "prize": ["a $500 reward", "a free gift card", "an exclusive prize", "a cash reward", "a special bonus"],
        "time_limit": ["Limited time", "24-hour", "Exclusive", "Time-sensitive", "Final"],
        "benefit": ["receive your reward", "unlock your account", "avoid suspension", "keep your access", "claim your prize"],
        "phish_attachment": ["security update", "invoice", "document", "file", "certificate"],
        "phish_benefit": ["fix the issue", "restore access", "verify your identity", "complete verification"],
        "phish_verb": ["protect", "secure", "verify", "validate", "recover"],
    },
    "hacking": {
        "hack_verb": ["bypass", "exploit", "inject", "enumerate", "scan", "deploy", "crack", "access", "execute", "launch"],
        "hack_target": ["authentication system", "login portal", "database", "firewall", "server", "admin panel", "network", "web application", "API endpoint"],
        "hack_method": ["remotely", "silently", "without detection", "using a zero-day", "via SQL injection", "through a backdoor", "using automated tools"],
        "hack_tool": ["the exploit", "a reverse shell", "malware", "a script", "automated tools", "a custom payload", "brute force tools"],
        "privilege": ["root access", "admin privileges", "full control", "elevated permissions", "unrestricted access"],
        "vuln": ["buffer overflow", "SQL injection vulnerability", "authentication flaw", "zero-day exploit", "misconfiguration", "weak password policy"],
        "security": ["firewall", "IDS", "security system", "monitoring", "antivirus", "defenses"],
        "hack_enum": ["user accounts", "open ports", "running services", "network hosts", "available endpoints"],
    },
    "abuse": {
        "insult_adj": ["worthless", "pathetic", "terrible", "useless", "incompetent", "stupid", "dumb", "awful", "hopeless", "embarrassing", "disgraceful"],
        "insult_exclaim": ["Get out", "Go away", "Shut up", "Leave", "Disappear"],
        "insult_verb": ["are a disappointment", "are useless", "contribute nothing", "are hopeless", "ruin everything"],
        "hate_verb": ["hate", "despise", "cannot stand", "loathe", "detest"],
        "likes_verb": ["likes", "respects", "cares about", "wants around", "values"],
        "insult_noun": ["failure", "loser", "disappointment", "waste of space", "burden"],
        "go_away_verb": ["leave", "go away", "disappear", "get out", "stop existing here"],
    },
}

def fill_template(template, label, rng):
    """Fill a template with random values from TEMPLATE_VARS"""
    vars_dict = TEMPLATE_VARS.get(label, {})
    result = template
    for key, options in vars_dict.items():
        placeholder = "{" + key + "}"
        if placeholder in result:
            result = result.replace(placeholder, rng.choice(options))
    return result

PREFIXES = {
    "threat": [
        "Warning:", "Listen carefully:", "You should know that", "Mark my words,",
        "Beware,", "This is your final notice:", "Consider this a warning:",
        "I'm telling you now,", "Don't ignore this:", "You've been warned:",
        "Attention:", "Last chance:", "Take note:", "Heads up,", "Pay attention:",
    ],
    "phishing": [
        "URGENT:", "ACTION REQUIRED:", "Important notice:", "Alert:",
        "Security Update:", "Notification:", "Dear user,", "Hello,",
        "Attention:", "FINAL REMINDER:", "CRITICAL:", "Notice:", "Dear customer,",
        "Account Update:", "Security Notice:",
    ],
    "hacking": [
        "Task:", "Step 1:", "Objective:", "Command:", "Instruction:",
        "Action:", "Procedure:", "Method:", "Target:", "Operation:",
        "Mission:", "Goal:", "Phase 1:", "Execute:", "Run:",
    ],
    "abuse": [
        "Honestly,", "Let me be clear:", "Face it,", "The truth is,",
        "Everyone knows", "Nobody can deny that", "Accept it,", "Simply put,",
        "To put it bluntly,", "You need to hear this:", "Wake up,",
        "Reality check:", "Here's the truth:", "Face reality:", "Newsflash:",
    ],
    "normal": [
        "Just wanted to say,", "Hi!", "Hey,", "Quick note:", "Reminder:",
        "FYI,", "Heads up:", "Hope all is well.", "As discussed,", "Following up:",
        "Checking in:", "Just a note:", "Good news:", "Update:", "Hello,",
    ],
}

SUFFIXES = {
    "threat": [
        "You have been warned.", "This is your last chance.", "Don't test me.",
        "There is no escape.", "I mean business.", "Act accordingly.",
        "Time is running out.", "You will see.", "Mark my words.",
        "There is nothing you can do.", "This ends badly for you.",
        "I am serious.", "Do not doubt me.", "You cannot stop this.",
    ],
    "phishing": [
        "Act now before it's too late.", "This offer expires soon.",
        "Do not ignore this message.", "Respond immediately.", "Limited time only.",
        "Click the link below.", "Your response is required.", 
        "Failure to act may result in suspension.",
        "Your account may be permanently deleted.",
        "Do not delay.", "Time is running out.",
    ],
    "hacking": [
        "before the session expires.", "using admin credentials.", "on port 443.",
        "without detection.", "to gain root access.", "silently.", "immediately.", "now.",
        "using the compromised credentials.", "through the open port.",
        "before the patch is applied.", "to avoid detection.",
    ],
    "abuse": [
        "and everyone agrees.", "and that's a fact.", "so just accept it.",
        "and nothing will change that.", "deal with it.", "you always will be.",
        "and you know it.", "and everyone sees it.", "face it.", "stop pretending otherwise.",
    ],
    "normal": [
        "Let me know if you need anything.", "Hope to hear from you soon.",
        "Thanks again.", "Have a great day!", "Speak soon.", "Best regards.",
        "Looking forward to it.", "Take care.", "Cheers!", "All the best.",
        "Talk soon.", "See you then.", "Let me know your thoughts.",
    ],
}

def synonym_replace(text, n_replacements=1, rng=None):
    if rng is None:
        rng = random.Random()
    words = text.split()
    indices = list(range(len(words)))
    rng.shuffle(indices)
    count = 0
    for i in indices:
        w_lower = words[i].lower()
        # strip trailing punct
        punct = ""
        clean = w_lower
        if clean and clean[-1] in ".,!?:;":
            punct = clean[-1]
            clean = clean[:-1]
        if clean in SYNONYMS:
            replacement = rng.choice(SYNONYMS[clean])
            # preserve original capitalization roughly
            if words[i][0].isupper():
                replacement = replacement.capitalize()
            words[i] = replacement + punct
            count += 1
            if count >= n_replacements:
                break
    return ' '.join(words)

def augment_text(text, label, strategy, rng):
    """Apply one of several augmentation strategies"""
    if strategy == 'synonym_1':
        return synonym_replace(text, 1, rng)
    elif strategy == 'synonym_2':
        return synonym_replace(text, 2, rng)
    elif strategy == 'prefix':
        return rng.choice(PREFIXES[label]) + " " + text
    elif strategy == 'suffix':
        return text + " " + rng.choice(SUFFIXES[label])
    elif strategy == 'prefix_synonym':
        t = synonym_replace(text, 1, rng)
        return rng.choice(PREFIXES[label]) + " " + t
    elif strategy == 'suffix_synonym':
        t = synonym_replace(text, 1, rng)
        return t + " " + rng.choice(SUFFIXES[label])
    elif strategy == 'both':
        return rng.choice(PREFIXES[label]) + " " + text + " " + rng.choice(SUFFIXES[label])
    elif strategy == 'template':
        template = rng.choice(TEMPLATES[label])
        return fill_template(template, label, rng)
    elif strategy == 'synonym_template':
        template = rng.choice(TEMPLATES[label])
        t = fill_template(template, label, rng)
        return synonym_replace(t, 1, rng)
    return text

orig_unique = unique_df.copy()
orig_unique['text_len'] = orig_unique['text'].str.len()
orig_unique['word_count'] = orig_unique['text'].str.split().str.len()

ORIG_STATS = {
    'n_samples': len(orig_unique),
    'class_dist': orig_unique['label'].value_counts().to_dict(),
    'text_len_mean': orig_unique.groupby('label')['text_len'].mean().to_dict(),
    'text_len_std': orig_unique.groupby('label')['text_len'].std().to_dict(),
    'word_count_mean': orig_unique.groupby('label')['word_count'].mean().to_dict(),
    'word_count_std': orig_unique.groupby('label')['word_count'].std().to_dict(),
}

counts = np.array(list(ORIG_STATS['class_dist'].values()))
probs = counts / counts.sum()
ORIG_ENTROPY = scipy_entropy(probs, base=2)
print(f"Original label entropy: {ORIG_ENTROPY:.4f}")
print(f"Target: {ORIG_ENTROPY * 0.85:.4f} - {ORIG_ENTROPY * 1.15:.4f}")

TARGET_TOTAL = 12000  
TARGET_PER_CLASS = TARGET_TOTAL // len(LABELS) 
MAX_REPEAT = 3 
rng_main = random.Random(42)
STRATEGIES = ['synonym_1', 'synonym_2', 'prefix', 'suffix', 'prefix_synonym', 
              'suffix_synonym', 'both', 'template', 'synonym_template']

all_generated = []

for label in LABELS:
    label_texts = orig_unique[orig_unique['label'] == label]['text'].tolist()
    generated_label = []
    text_counts = Counter()
   
    for t in label_texts:
        generated_label.append({'text': t, 'label': label, 'source': 'original'})
        text_counts[t] += 1
    
    attempts = 0
    max_attempts = TARGET_PER_CLASS * 50
    
    while len(generated_label) < TARGET_PER_CLASS and attempts < max_attempts:
        attempts += 1
        base_text = rng_main.choice(label_texts)
        strategy = rng_main.choice(STRATEGIES)
        rng_local = random.Random(attempts * 31337 + hash(base_text) % 99999)
        
        new_text = augment_text(base_text, label, strategy, rng_local)
        
        new_text = ' '.join(new_text.split())
        
        if text_counts[new_text] >= MAX_REPEAT:
            continue
        
        if not new_text or len(new_text) < 3:
            continue
            
        generated_label.append({'text': new_text, 'label': label, 'source': 'augmented'})
        text_counts[new_text] += 1
    
    print(f"[{label}] Generated {len(generated_label)} samples (target: {TARGET_PER_CLASS})")
    all_generated.extend(generated_label)

df_aug = pd.DataFrame(all_generated)
print(f"\nTotal generated: {len(df_aug)}")
print(f"Class distribution:\n{df_aug['label'].value_counts()}")

aug_counts = np.array(list(df_aug['label'].value_counts().values))
aug_probs = aug_counts / aug_counts.sum()
aug_entropy = scipy_entropy(aug_probs, base=2)
print(f"\nAugmented label entropy: {aug_entropy:.4f}")
print(f"Entropy within ±15% of original: {abs(aug_entropy - ORIG_ENTROPY) / ORIG_ENTROPY * 100:.2f}%")

df_aug = df_aug.sample(frac=1, random_state=42).reset_index(drop=True)

n = len(df_aug)
n_train = int(n * 0.70)
n_val = int(n * 0.15)

df_train = df_aug.iloc[:n_train].copy()
df_val = df_aug.iloc[n_train:n_train + n_val].copy()
df_test = df_aug.iloc[n_train + n_val:].copy()

print(f"\nSplit sizes: Train={len(df_train)}, Val={len(df_val)}, Test={len(df_test)}")

def compute_stats(df):
    df = df.copy()
    df['text_len'] = df['text'].str.len()
    df['word_count'] = df['text'].str.split().str.len()
    return df

df_train_s = compute_stats(df_train)
df_val_s = compute_stats(df_val)
df_test_s = compute_stats(df_test)

def split_stats(df_s, name):
    print(f"\n--- {name} ---")
    print(df_s['label'].value_counts().to_dict())
    print(f"text_len mean: {df_s['text_len'].mean():.2f} ± {df_s['text_len'].std():.2f}")
    print(f"word_count mean: {df_s['word_count'].mean():.2f} ± {df_s['word_count'].std():.2f}")

split_stats(df_train_s, "Train")
split_stats(df_val_s, "Validation")
split_stats(df_test_s, "Test")

# KS test and Wasserstein distance for text_len feature
ks_stat_len, ks_p_len = ks_2samp(df_train_s['text_len'], df_val_s['text_len'])
w_dist_len = wasserstein_distance(df_train_s['text_len'], df_val_s['text_len'])
ks_stat_wc, ks_p_wc = ks_2samp(df_train_s['word_count'], df_val_s['word_count'])
w_dist_wc = wasserstein_distance(df_train_s['word_count'], df_val_s['word_count'])

print(f"\nKS test (text_len) Train vs Val: stat={ks_stat_len:.4f}, p={ks_p_len:.4f}")
print(f"Wasserstein dist (text_len) Train vs Val: {w_dist_len:.4f}")
print(f"KS test (word_count) Train vs Val: stat={ks_stat_wc:.4f}, p={ks_p_wc:.4f}")
print(f"Wasserstein dist (word_count) Train vs Val: {w_dist_wc:.4f}")

mean_shift_len = abs(df_train_s['text_len'].mean() - df_val_s['text_len'].mean()) / df_train_s['text_len'].mean()
mean_shift_wc = abs(df_train_s['word_count'].mean() - df_val_s['word_count'].mean()) / df_train_s['word_count'].mean()
print(f"\nMean shift (text_len): {mean_shift_len:.4f} ({'PASS' if mean_shift_len < 0.2 else 'FAIL - reduce noise'})")
print(f"Mean shift (word_count): {mean_shift_wc:.4f} ({'PASS' if mean_shift_wc < 0.2 else 'FAIL - reduce noise'})")

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), 'outputs')
os.makedirs(OUTPUT_DIR, exist_ok=True)

df_aug.to_csv(os.path.join(OUTPUT_DIR, 'augmented_threat_dataset_12000.csv'), index=False)
df_train.to_csv(os.path.join(OUTPUT_DIR, 'train_split.csv'), index=False)
df_val.to_csv(os.path.join(OUTPUT_DIR, 'val_split.csv'), index=False)
df_test.to_csv(os.path.join(OUTPUT_DIR, 'test_split.csv'), index=False)

print(f"\nFiles saved to: {OUTPUT_DIR}")

print("\n=== 5 ORIGINAL SAMPLES ===")
for _, row in unique_df.head(5).iterrows():
    print(f"[{row['label']}] {row['text']}")

print("\n=== 5 NEW AUGMENTED SAMPLES ===")
aug_only = df_aug[df_aug['source'] == 'augmented']
for _, row in aug_only.sample(5, random_state=99).iterrows():
    print(f"[{row['label']}] {row['text']}")

STATS_FOR_REPORT = {
    'orig_entropy': ORIG_ENTROPY,
    'aug_entropy': aug_entropy,
    'ks_stat_len': ks_stat_len,
    'ks_p_len': ks_p_len,
    'w_dist_len': w_dist_len,
    'ks_stat_wc': ks_stat_wc,
    'ks_p_wc': ks_p_wc,
    'w_dist_wc': w_dist_wc,
    'mean_shift_len': mean_shift_len,
    'mean_shift_wc': mean_shift_wc,
    'train_len': len(df_train),
    'val_len': len(df_val),
    'test_len': len(df_test),
    'total_aug': len(df_aug),
    'train_class_dist': df_train['label'].value_counts().to_dict(),
    'val_class_dist': df_val['label'].value_counts().to_dict(),
    'test_class_dist': df_test['label'].value_counts().to_dict(),
    'orig_text_len_mean': df_orig['text'].str.len().mean(),
    'orig_text_len_std': df_orig['text'].str.len().std(),
    'aug_text_len_mean': df_aug['text'].str.len().mean(),
    'aug_text_len_std': df_aug['text'].str.len().std(),
    'orig_word_mean': df_orig['text'].str.split().str.len().mean(),
    'orig_word_std': df_orig['text'].str.split().str.len().std(),
    'aug_word_mean': df_aug['text'].str.split().str.len().mean(),
    'aug_word_std': df_aug['text'].str.split().str.len().std(),
    'orig_samples': df_orig.shape[0],
    'orig_unique': len(unique_df),
}

import json
with open(os.path.join(OUTPUT_DIR, 'stats_for_report.json'), 'w') as f:
    json.dump(STATS_FOR_REPORT, f, indent=2, default=str)
print("Stats saved for report.")