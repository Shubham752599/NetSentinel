
from flask import Flask, jsonify
from flask_cors import CORS

from config import Config
from database.db import mysql
from routes.devices import device_bp
from routes.scans import scan_bp
from routes.alerts import alert_bp
from routes.phishing import phishing_bp
from routes.network_scan import network_scan_bp

app = Flask(__name__)

# Load configuration
app.config.from_object(Config)

# Enable frontend communication
# Allow only the deployed frontend and local development origins
CORS(
    app,
    resources={
        r"/api/*": {
            "origins": [
                "https://netsentinel-frontend-bpb6.onrender.com",
                "http://localhost:5173",
                "http://localhost:5174",
                "http://localhost:5175",
                "http://localhost:5176",
                "http://127.0.0.1:5173",
                "http://127.0.0.1:5176"
            ]
        }
    }
)

# Initialize shared MySQL connection
mysql.init_app(app)

# Register API routes
app.register_blueprint(device_bp)
app.register_blueprint(scan_bp)
app.register_blueprint(alert_bp)
app.register_blueprint(phishing_bp)
app.register_blueprint(network_scan_bp)
@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "project": "NetSentinel",
        "message": "Backend is running successfully!",
        "status": "online"
    })


@app.route("/api/health", methods=["GET"])
def health():
    try:
        cursor = mysql.connection.cursor()
        cursor.execute("SELECT 1")
        cursor.fetchone()
        cursor.close()


        return jsonify({
            "status": "healthy",
            "database": "connected"
        })

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500


if __name__ == "__main__":
    app.run(debug=False, port=5000)