
from flask import Blueprint, jsonify, request
from database.db import mysql
from pathlib import Path
from functools import lru_cache
from urllib.parse import urlparse
import ipaddress
import joblib
import re

phishing_bp = Blueprint("phishing", __name__)

MODEL_PATH = (
    Path(__file__).resolve().parent.parent
    / "models"
    / "phishing_model.joblib"
)

TRUSTED_DOMAINS = {
    "google.com",
    "github.com",
    "microsoft.com",
    "wikipedia.org",
    "example.com",
}


def is_trusted_domain(hostname):
    hostname = hostname.lower().rstrip(".")

    for domain in TRUSTED_DOMAINS:
        if hostname == domain or hostname.endswith("." + domain):
            return True

    return False


def is_valid_hostname(hostname):
    if not hostname or any(char.isspace() for char in hostname):
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
        ascii_hostname = ascii_hostname.rstrip(".")
        labels = ascii_hostname.split(".")

        return (
            len(ascii_hostname) <= 253
            and len(labels) >= 2
            and all(
                re.fullmatch(
                    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",
                    label
                )
                for label in labels
            )
        )
    except UnicodeError:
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

    if any(char.isspace() for char in url):
        return jsonify({
            "error": "Please enter a valid website URL."
        }), 400

    if not urlparse(url).scheme:
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
    except ValueError:
        return jsonify({
            "error": "Please enter a valid HTTP or HTTPS URL."
        }), 400

    if (
        parsed.scheme not in ("http", "https")
        or not is_valid_hostname(hostname)
    ):
        return jsonify({
            "error": "Please enter a valid HTTP or HTTPS URL."
        }), 400

    hostname = hostname.lower().rstrip(".")
    cursor = None

    try:
        try:
            ipaddress.ip_address(hostname)
            is_ip_address = True
        except ValueError:
            is_ip_address = False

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
