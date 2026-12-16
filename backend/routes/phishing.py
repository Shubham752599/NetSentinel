
from flask import Blueprint, jsonify, request
from database.db import mysql
from pathlib import Path
from functools import lru_cache
from urllib.parse import urlparse
import ipaddress
import joblib

phishing_bp = Blueprint("phishing", __name__)

MODEL_PATH = (
    Path(__file__).resolve().parent.parent
    / "models"
    / "phishing_model.joblib"
)

# Explicitly trusted domains.
# Maintain this list carefully.
TRUSTED_DOMAINS = {
    "google.com",
    "github.com",
    "microsoft.com",
    "wikipedia.org",
    "example.com",  # Reserved example/testing domain
}


def is_trusted_domain(hostname):
    hostname = hostname.lower().rstrip(".")

    for domain in TRUSTED_DOMAINS:
        if hostname == domain or hostname.endswith("." + domain):
            return True

    return False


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

    hostname = parsed.hostname.lower().rstrip(".")

    try:
        # Reject malformed hostnames and IP addresses from the
        # trusted-domain shortcut.
        try:
            ipaddress.ip_address(hostname)
            is_ip_address = True
        except ValueError:
            is_ip_address = False

        cursor = None

        # Trusted-domain match: bypass ML false positives.
        trusted_match = (
            not is_ip_address
            and is_trusted_domain(hostname)
        )

        if trusted_match:
            result = "Legitimate"
            confidence = None
            detection_method = "trusted_domain_allowlist"
            message = (
                "Hostname matches the configured trusted-domain "
                "allowlist. This does not guarantee that every page "
                "or link is safe."
            )

        else:
            model = load_model()

            prediction = int(model.predict([url])[0])
            probabilities = model.predict_proba([url])[0]

            phishing_index = list(model.classes_).index(1)
            phishing_score = float(
                probabilities[phishing_index]
            ) * 100

            result = (
                "Phishing" if prediction == 1 else "Legitimate"
            )

            confidence = round(
                phishing_score if prediction == 1
                else 100 - phishing_score,
                2
            )

            detection_method = "machine_learning"

            message = (
                "Potential phishing URL detected by the ML model."
                if prediction == 1
                else "No phishing pattern detected by the ML model. "
                     "This does not guarantee website safety."
            )

        is_phishing = result == "Phishing"

        cursor = mysql.connection.cursor()

        cursor.execute(
            "INSERT INTO scan_history (url, result) VALUES (%s, %s)",
            (url, result)
        )

        if is_phishing:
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

        return jsonify({
            "status": "success",
            "url": url,
            "prediction": result,
            "is_phishing": is_phishing,
            "confidence": confidence,
            "detection_method": detection_method,
            "message": message
        }), 200

    except FileNotFoundError as error:
        return jsonify({"error": str(error)}), 503

    except Exception:
        try:
            mysql.connection.rollback()
        except Exception:
            pass

        return jsonify({
            "error": "Prediction failed. Check backend logs."
        }), 500

    finally:
        if cursor:
            try:
                cursor.close()
            except Exception:
                pass
