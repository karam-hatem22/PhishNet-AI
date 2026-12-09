import os
import re
import pandas as pd
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
from sklearn.model_selection import GridSearchCV, train_test_split
from sklearn.preprocessing import LabelEncoder
DATA_FILE = os.path.join(os.path.dirname(__file__), 'threat_text_dataset_10000_rows.csv')
MODEL_FILE = os.path.join(os.path.dirname(__file__), 'threat_model.pkl')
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
    df = pd.read_csv(DATA_FILE)
    if 'text' not in df.columns or 'label' not in df.columns:
        raise ValueError("Dataset must contain 'text' and 'label' columns.")
    df = df.dropna(subset=['text', 'label']).reset_index(drop=True)
    df['cleaned'] = df['text'].apply(clean_text)
    return df
def prepare_data(df: pd.DataFrame):
    label_encoder = LabelEncoder()
    df['encoded_label'] = label_encoder.fit_transform(df['label'])

    vectorizer = TfidfVectorizer(
        ngram_range=(1, 3),
        max_features=10000,
        sublinear_tf=True,
        min_df=2,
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
    print("Loading dataset")
    df = load_dataset()
    print("Preparing data")
    x_train, x_test, y_train, y_test, label_encoder, vectorizer = prepare_data(df)
    if not (os.path.exists(MODEL_FILE) and os.path.exists(VECTORIZER_FILE) and os.path.exists(LABEL_ENCODER_FILE)):
        print("\nModel files not found. Starting training process (this might take a few minutes)...")
        search = GridSearchCV(
            RandomForestClassifier(random_state=42, n_jobs=-1),
            param_grid={
                'n_estimators': [150, 250, 400],
                'max_depth': [None, 30, 50],
                'min_samples_leaf': [1, 2, 4],
                'class_weight': ['balanced', 'balanced_subsample'],
            },
            scoring='f1_weighted',
            cv=3,
            n_jobs=-1,
            verbose=1,
        )
        search.fit(x_train, y_train)
        model = search.best_estimator_
        print("\nBest Parameters found:", search.best_params_)
        print("\nSaving files to disk...")
        joblib.dump(model, MODEL_FILE)
        joblib.dump(vectorizer, VECTORIZER_FILE)
        joblib.dump(label_encoder, LABEL_ENCODER_FILE)
        print("Model, Vectorizer, and Label Encoder saved successfully!")
    else:
        print("\nModel files found. Loading from disk...")
        model = joblib.load(MODEL_FILE)
    evaluate_model(model, x_test, y_test, label_encoder)
def predict_text(text: str):
    if not (os.path.exists(MODEL_FILE) and os.path.exists(VECTORIZER_FILE) and os.path.exists(LABEL_ENCODER_FILE)):
        print("Error: Model files not found. Please train the model first.")
        return
    model = joblib.load(MODEL_FILE)
    vectorizer = joblib.load(VECTORIZER_FILE)
    label_encoder = joblib.load(LABEL_ENCODER_FILE)
    cleaned = clean_text(text)
    vector = vectorizer.transform([cleaned])
    pred = model.predict(vector)
    label = label_encoder.inverse_transform(pred)[0]
    print(f"Text: '{text}'")
    print(f"Prediction: -> {label} <-")
if __name__ == '__main__':
    run_pipeline()
    print("\n Testing Live Predictions \n")
    predict_text("Your bank account is compromised, please click here to verify your identity.")
    predict_text("Hey, are we still meeting for lunch tomorrow at 2 PM?")
    predict_text("I will destroy your server and leak all your databases.")
    predict_text('if i see you i will break your legs')
    predict_text("Can you please send me the weekly report by 5 PM today?")
    predict_text("I really enjoyed the movie we watched last night, let's do it again!")

    predict_text("URGENT: Your PayPal account has been suspended. Click here to update your billing information immediately.")
    predict_text("Congratulations! You have been selected to receive a free $1000 Amazon gift card. Claim it now at http://win-free-money.com")

    predict_text("If you don't send the money within 24 hours, I know where you live and I will hurt your family.")
    predict_text("I have planted a logic bomb in your network. Pay the ransom or I will wipe all your servers.")

    predict_text("You are the most stupid and pathetic person I have ever met. You disgust me.")
    predict_text("Shut up you absolute idiot, nobody cares about your trash opinions.")

    predict_text("I found an SQL injection vulnerability in the login page and managed to dump the entire user database.")
    predict_text("We can bypass the firewall using a reverse shell payload over port 443.")
