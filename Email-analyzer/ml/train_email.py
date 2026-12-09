import os
import re
import pandas as pd
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

# Paths
DATA_FILE = os.path.join(os.path.dirname(__file__), 'spam.csv')
MODEL_FILE = os.path.join(os.path.dirname(__file__), 'spam_model.pkl')
VECTORIZER_FILE = os.path.join(os.path.dirname(__file__), 'vectorizer.pkl')
LABEL_ENCODER_FILE = os.path.join(os.path.dirname(__file__), 'label_encoder.pkl')

def clean_text(text: str) -> str:
    text = str(text).lower()
    text = re.sub(r'[^a-z\s]', ' ', text)
    text = re.sub(r'\s+', ' ', text).strip()
    return text

def load_dataset() -> pd.DataFrame:
    if not os.path.exists(DATA_FILE):
        raise FileNotFoundError(f"Dataset not found: {DATA_FILE}")
    
    # The spam.csv has v1 (label) and v2 (text)
    df = pd.read_csv(DATA_FILE, encoding='latin-1')
    df = df[['v1', 'v2']]
    df.columns = ['label', 'text']
    
    df = df.dropna(subset=['text', 'label']).reset_index(drop=True)
    df['cleaned'] = df['text'].apply(clean_text)
    return df

def prepare_data(df: pd.DataFrame):
    label_encoder = LabelEncoder()
    df['encoded_label'] = label_encoder.fit_transform(df['label'])

    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=5000,
        stop_words='english'
    )
    x = vectorizer.fit_transform(df['cleaned'])
    y = df['encoded_label']

    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.2, stratify=y, random_state=42
    )
    return x_train, x_test, y_train, y_test, label_encoder, vectorizer

def evaluate_model(model, x_test, y_test, label_encoder):
    print("\nEvaluating model...")
    test_pred = model.predict(x_test) 
    print("\n Model Evaluation Results ")
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, test_pred))
    print("\nClassification Report:")
    print(classification_report(y_test, test_pred, target_names=label_encoder.classes_))
    print(f"Accuracy: {accuracy_score(y_test, test_pred):.4f}")

def run_pipeline():
    print("Loading dataset...")
    df = load_dataset()
    print("Preparing data...")
    x_train, x_test, y_train, y_test, label_encoder, vectorizer = prepare_data(df)
    
    print("\nStarting training process...")
    model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    model.fit(x_train, y_train)
    
    print("\nSaving files to disk...")
    joblib.dump(model, MODEL_FILE)
    joblib.dump(vectorizer, VECTORIZER_FILE)
    joblib.dump(label_encoder, LABEL_ENCODER_FILE)
    print("Model, Vectorizer, and Label Encoder saved successfully!")
    
    evaluate_model(model, x_test, y_test, label_encoder)

if __name__ == '__main__':
    run_pipeline()
