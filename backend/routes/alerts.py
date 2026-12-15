
from flask import Blueprint, jsonify, request
from database.db import mysql

alert_bp = Blueprint("alerts", __name__)


# GET: Fetch all alerts
@alert_bp.route("/api/alerts", methods=["GET"])
def get_alerts():
    try:
        cursor = mysql.connection.cursor()
        cursor.execute("""
            SELECT id, title, message, severity, is_read, created_at
            FROM alerts
            ORDER BY id DESC
        """)
        rows = cursor.fetchall()
        cursor.close()

        alerts = []
        for row in rows:
            alerts.append({
                "id": row[0],
                "title": row[1],
                "message": row[2],
                "severity": row[3],
                "is_read": bool(row[4]),
                "created_at": str(row[5])
            })

        return jsonify(alerts)

    except Exception as e:
        return jsonify({"message": str(e)}), 500


# POST: Create new alert
@alert_bp.route("/api/alerts", methods=["POST"])
def add_alert():
    data = request.get_json(silent=True) or {}

    title = data.get("title", "").strip()
    message = data.get("message", "").strip()
    severity = data.get("severity", "Medium").strip()

    if not title:
        return jsonify({"message": "Alert title is required"}), 400

    if severity not in ["High", "Medium", "Low"]:
        return jsonify({"message": "Invalid severity"}), 400

    try:
        cursor = mysql.connection.cursor()
        cursor.execute("""
            INSERT INTO alerts (title, message, severity)
            VALUES (%s, %s, %s)
        """, (title, message, severity))

        mysql.connection.commit()
        cursor.close()

        return jsonify({"message": "Alert created successfully"}), 201

    except Exception as e:
        mysql.connection.rollback()
        return jsonify({"message": str(e)}), 500


# PUT: Mark alert as read
@alert_bp.route("/api/alerts/<int:alert_id>/read", methods=["PUT"])
def mark_alert_read(alert_id):
    try:
        cursor = mysql.connection.cursor()
        cursor.execute("""
            UPDATE alerts SET is_read = 1 WHERE id = %s
        """, (alert_id,))

        if cursor.rowcount == 0:
            cursor.close()
            return jsonify({"message": "Alert not found"}), 404

        mysql.connection.commit()
        cursor.close()

        return jsonify({"message": "Alert marked as read"})

    except Exception as e:
        mysql.connection.rollback()
        return jsonify({"message": str(e)}), 500


# DELETE: Delete alert
@alert_bp.route("/api/alerts/<int:alert_id>", methods=["DELETE"])
def delete_alert(alert_id):
    try:
        cursor = mysql.connection.cursor()
        cursor.execute(
            "DELETE FROM alerts WHERE id = %s",
            (alert_id,)
        )

        if cursor.rowcount == 0:
            cursor.close()
            return jsonify({"message": "Alert not found"}), 404

        mysql.connection.commit()
        cursor.close()

        return jsonify({"message": "Alert deleted successfully"})

    except Exception as e:
        mysql.connection.rollback()
        return jsonify({"message": str(e)}), 500
