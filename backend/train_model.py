
import os
import pandas as pd
import joblib

from sklearn.model_selection import GroupShuffleSplit
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

from services.url_features import (
    extract_hostname,
    normalize_url_for_model
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_PATH = os.path.join(
    BASE_DIR, "dataset", "phishing_url_dataset.csv"
)

MODEL_DIR = os.path.join(BASE_DIR, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.joblib")

print("Loading dataset...")

df = pd.read_csv(DATASET_PATH)

df = df[["URL", "Label"]].dropna().copy()

df["URL"] = df["URL"].astype(str).str.strip()
df["Label"] = pd.to_numeric(df["Label"], errors="coerce")

df = df.dropna()
df = df[df["URL"].str.len().between(1, 2048)]
df["Label"] = df["Label"].astype(int)
df = df[df["Label"].isin([0, 1])]
df = df.drop_duplicates(subset=["URL"])

# Dataset labels:
# 0 = Phishing
# 1 = Legitimate
#
# Model labels:
# 1 = Phishing
# 0 = Legitimate

X = df["URL"].tolist()
y = (df["Label"] == 0).astype(int).values

groups = df["URL"].apply(extract_hostname).values

valid = groups != ""

X = [url for url, keep in zip(X, valid) if keep]
y = y[valid]
groups = groups[valid]

if len(set(y)) != 2:
    raise ValueError("Dataset must contain both classes.")

print("Total URLs:", len(X))
print("Unique hostnames:", len(set(groups)))

# Split by hostname instead of randomly splitting URLs.
# This gives a more realistic unseen-domain evaluation.

splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_indices, test_indices = next(
    splitter.split(X, y, groups)
)

X_train = [X[i] for i in train_indices]
X_test = [X[i] for i in test_indices]

y_train = y[train_indices]
y_test = y[test_indices]

print("Training URLs:", len(X_train))
print("Testing URLs:", len(X_test))

print(
    "Overlapping hostnames:",
    len(set(groups[train_indices]) & set(groups[test_indices]))
)

model = Pipeline([
    (
        "normalize",
        __import__(
            "sklearn.preprocessing",
            fromlist=["FunctionTransformer"]
        ).FunctionTransformer(
            normalize_url_for_model,
            validate=False
        )
    ),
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
            max_iter=30,
            tol=0.001,
            class_weight="balanced",
            random_state=42
        )
    )
])

print("\nTraining model...")
model.fit(X_train, y_train)

predictions = model.predict(X_test)

print("\nDOMAIN-BASED MODEL EVALUATION")

print(
    "Accuracy:",
    round(accuracy_score(y_test, predictions) * 100, 2), "%"
)

print(
    "Precision:",
    round(precision_score(y_test, predictions, zero_division=0) * 100, 2), "%"
)

print(
    "Recall:",
    round(recall_score(y_test, predictions, zero_division=0) * 100, 2), "%"
)

print(
    "F1 Score:",
    round(f1_score(y_test, predictions, zero_division=0) * 100, 2), "%"
)

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        target_names=["Legitimate", "Phishing"],
        zero_division=0
    )
)

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

# Save the trained model.
os.makedirs(MODEL_DIR, exist_ok=True)

joblib.dump(model, MODEL_PATH)

print("\nModel saved successfully:", MODEL_PATH)

# Test some known legitimate URLs.
test_urls = [
    "https://google.com",
    "https://github.com",
    "https://microsoft.com",
    "https://wikipedia.org",
    "http://example.com"
]

print("\nKNOWN LEGITIMATE URL SANITY CHECK")

for url in test_urls:
    prediction = int(model.predict([url])[0])
    probability = model.predict_proba([url])[0][1] * 100

    result = "Phishing" if prediction == 1 else "Legitimate"

    print(
        f"{url} => {result} "
        f"(Phishing model score: {probability:.2f}%)"
    )
