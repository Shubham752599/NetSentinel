
from flask import Blueprint, jsonify, request
from database.db import mysql
from pathlib import Path
from functools import lru_cache
from urllib.parse import urlparse
import joblib

phishing_bp = Blueprint("phishing", __name__)

MODEL_PATH = (
    Path(__file__).resolve().parent.parent
    / "models"
    / "phishing_model.joblib"
)


@lru_cache(maxsize=1)
def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "ML model not found. Run python train_model.py first."
        )
    return joblib.load(MODEL_PATH)


@phishing_bp.route("/api/predict", methods=["POST"])
def predict_url():
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()

    if not url:
        return jsonify({"error": "URL is required."}), 400

    if len(url) > 2048:
        return jsonify({"error": "URL is too long."}), 400

    if not urlparse(url).scheme:
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return jsonify({
            "error": "Please enter a valid HTTP or HTTPS URL."
        }), 400

    cursor = None

    try:
        model = load_model()

        prediction = int(model.predict([url])[0])
        probabilities = model.predict_proba([url])[0]
        phishing_index = list(model.classes_).index(1)
        confidence = float(probabilities[phishing_index]) * 100

        result = "Phishing" if prediction == 1 else "Legitimate"

        cursor = mysql.connection.cursor()

        cursor.execute(
            "INSERT INTO scan_history (url, result) VALUES (%s, %s)",
            (url, result)
        )

        if prediction == 1:
            cursor.execute(
                """
                INSERT INTO alerts (title, message, severity)
                VALUES (%s, %s, %s)
                """,
                (
                    "Phishing URL Detected",
                    f"Suspicious URL detected by ML model: {url}",
                    "High"
                )
            )

        mysql.connection.commit()
        cursor.close()

        return jsonify({
            "status": "success",
            "url": url,
            "prediction": result,
            "is_phishing": prediction == 1,
            "confidence": round(confidence, 2),
            "message": (
                "Potential phishing URL detected."
                if prediction == 1
                else "No phishing pattern detected by the model."
            )
        }), 200

    except FileNotFoundError as error:
        return jsonify({"error": str(error)}), 503

    except Exception as error:
        mysql.connection.rollback()

        if cursor:
            cursor.close()

        return jsonify({
            "error": "Prediction failed.",
            "details": str(error)
        }), 500
