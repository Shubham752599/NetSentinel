import os
from flask import Flask, jsonify, request, session
from flask_cors import CORS

from config import Config
from database.db import mysql
from routes.devices import device_bp
from routes.scans import scan_bp
from routes.alerts import alert_bp
from routes.phishing import phishing_bp
from routes.network_scan import network_scan_bp
from routes.auth import auth_bp

app = Flask(__name__)
app.config.from_object(Config)
if not app.config.get("SECRET_KEY"):
    raise RuntimeError("SECRET_KEY is required. Set it in backend/.env or the deployment environment.")

ALLOWED_ORIGINS = [
    "https://netsentinel-frontend-bpb6.onrender.com",
    "http://localhost:5173",
    "http://localhost:5174",
    "http://localhost:5175",
    "http://localhost:5176",
    "http://127.0.0.1:5173",
    "http://127.0.0.1:5176",
]

CORS(
    app,
    resources={r"/api/*": {"origins": ALLOWED_ORIGINS}},
    supports_credentials=True,
)

mysql.init_app(app)

app.register_blueprint(auth_bp)
app.register_blueprint(device_bp)
app.register_blueprint(scan_bp)
app.register_blueprint(alert_bp)
app.register_blueprint(phishing_bp)
app.register_blueprint(network_scan_bp)

PUBLIC_API_PATHS = {
    "/api/health",
    "/api/auth/signup",
    "/api/auth/login",
    "/api/auth/me",
}


@app.before_request
def protect_api_routes():
    if not request.path.startswith("/api/") or request.method == "OPTIONS":
        return None

    # Local scanner remains independently authenticated with LOCAL_SCANNER_TOKEN.
    if request.path == "/api/network/sync":
        return None

    origin = request.headers.get("Origin")
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and origin and origin not in ALLOWED_ORIGINS:
        return jsonify({"message": "Request origin is not allowed."}), 403

    if request.path in PUBLIC_API_PATHS:
        return None

    if not session.get("user_id"):
        return jsonify({"message": "Authentication required. Please log in."}), 401

    # Device, alert-creation/deletion, and scan-history deletion are admin actions.
    method = request.method
    path = request.path
    admin_action = (
        (path == "/api/devices" and method == "POST")
        or (path.startswith("/api/devices/") and method in {"PUT", "DELETE"})
        or (path == "/api/alerts" and method == "POST")
        or (path.startswith("/api/alerts/") and method == "DELETE")
        or (path.startswith("/api/scans/") and method == "DELETE")
    )
    if admin_action and session.get("user_role") != "admin":
        return jsonify({"message": "Administrator permission required."}), 403

    return None


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "project": "NetSentinel",
        "message": "Backend is running successfully!",
        "status": "online",
    })


@app.route("/api/health", methods=["GET"])
def health():
    cursor = None
    try:
        cursor = mysql.connection.cursor()
        cursor.execute("SELECT 1")
        cursor.fetchone()
        return jsonify({"status": "healthy", "database": "connected"})
    except Exception as error:
        print(f"Health check database error: {error}")
        return jsonify({"status": "error", "message": "Database connection failed."}), 500
    finally:
        if cursor:
            cursor.close()


if __name__ == "__main__":
    app.run(debug=False, port=5000)
