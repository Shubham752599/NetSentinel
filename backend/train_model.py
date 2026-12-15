
import os
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_PATH = os.path.join(
    BASE_DIR, "dataset", "phishing_url_dataset.csv"
)

MODEL_DIR = os.path.join(BASE_DIR, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.joblib")

print("Loading dataset...")

df = pd.read_csv(DATASET_PATH)

df = df[["URL", "Label"]].dropna()
df["URL"] = df["URL"].astype(str).str.strip()
df["Label"] = pd.to_numeric(df["Label"], errors="coerce")
df = df.dropna()
df = df[df["URL"].str.len().between(1, 2048)]
df["Label"] = df["Label"].astype(int)
df = df[df["Label"].isin([0, 1])]
df = df.drop_duplicates(subset=["URL"])

# 0 = Phishing, 1 = Legitimate
# Model convention: 1 = Phishing, 0 = Legitimate
X = df["URL"]
y = (df["Label"] == 0).astype(int)

if set(y.unique()) != {0, 1}:
    raise ValueError("Dataset must contain both classes.")

print("Total URLs:", len(df))
print("Training model...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5),
            max_features=50000,
            sublinear_tf=True
        )
    ),
    (
        "classifier",
        SGDClassifier(
            loss="log_loss",
            max_iter=20,
            tol=0.001,
            class_weight="balanced",
            random_state=42
        )
    )
])

model.fit(X_train, y_train)

predictions = model.predict(X_test)

print("\nMODEL EVALUATION")
print("Accuracy:", round(accuracy_score(y_test, predictions) * 100, 2), "%")
print("Precision:", round(precision_score(y_test, predictions) * 100, 2), "%")
print("Recall:", round(recall_score(y_test, predictions) * 100, 2), "%")
print("F1 Score:", round(f1_score(y_test, predictions) * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(y_test, predictions))

os.makedirs(MODEL_DIR, exist_ok=True)
joblib.dump(model, MODEL_PATH)

print("\nModel saved successfully:", MODEL_PATH)
