
from flask import Blueprint, jsonify, request
from database.db import mysql

scan_bp = Blueprint("scans", __name__)

# GET: Fetch scan history
@scan_bp.route("/api/scans", methods=["GET"])
def get_scans():
    try:
        cursor = mysql.connection.cursor()

        cursor.execute("""
            SELECT id, url, result, scanned_at
            FROM scan_history
            ORDER BY id DESC
        """)

        rows = cursor.fetchall()
        cursor.close()

        scans = []

        for row in rows:
            scans.append({
                "id": row[0],
                "url": row[1],
                "result": row[2],
                "scanned_at": str(row[3])
            })

        return jsonify(scans)

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500


# POST: Save a new scan
@scan_bp.route("/api/scans", methods=["POST"])
def add_scan():
    data = request.get_json(silent=True) or {}

    url = data.get("url", "").strip()
    result = data.get("result", "").strip()

    if not url or not result:
        return jsonify({
            "status": "error",
            "message": "URL and result are required."
        }), 400

    cursor = None

    try:
        cursor = mysql.connection.cursor()

        cursor.execute("""
            INSERT INTO scan_history (url, result)
            VALUES (%s, %s)
        """, (url, result))

        mysql.connection.commit()
        cursor.close()

        return jsonify({
            "status": "success",
            "message": "Scan saved successfully!"
        }), 201

    except Exception as e:
        mysql.connection.rollback()

        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

# DELETE: Remove a scan record
@scan_bp.route("/api/scans/<int:scan_id>", methods=["DELETE"])
def delete_scan(scan_id):
    cursor = None

    try:
        cursor = mysql.connection.cursor()

        cursor.execute(
            "DELETE FROM scan_history WHERE id = %s",
            (scan_id,)
        )

        if cursor.rowcount == 0:
            cursor.close()
            return jsonify({
                "status": "error",
                "message": "Scan record not found."
            }), 404

        mysql.connection.commit()
        cursor.close()

        return jsonify({
            "status": "success",
            "message": "Scan record deleted successfully!"
        }), 200

    except Exception as e:
        mysql.connection.rollback()

        if cursor:
            cursor.close()

        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500
