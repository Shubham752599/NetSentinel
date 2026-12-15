
from flask import Blueprint, jsonify, request
from database.db import mysql

device_bp = Blueprint("devices", __name__)


# GET: Fetch all devices
@device_bp.route("/api/devices", methods=["GET"])
def get_devices():
    try:
        cursor = mysql.connection.cursor()

        cursor.execute("""
            SELECT id, device_name, ip_address,
                   device_type, status, created_at
            FROM devices
            ORDER BY id DESC
        """)

        rows = cursor.fetchall()
        cursor.close()

        devices = []

        for row in rows:
            devices.append({
                "id": row[0],
                "device_name": row[1],
                "ip_address": row[2],
                "device_type": row[3],
                "status": row[4],
                "created_at": str(row[5])
            })

        return jsonify(devices)

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500


# POST: Add a new device
@device_bp.route("/api/devices", methods=["POST"])
def add_device():
    data = request.get_json(silent=True) or {}

    device_name = data.get("device_name", "").strip()
    ip_address = data.get("ip_address", "").strip()
    device_type = data.get("device_type", "").strip()

    if not device_name or not ip_address or not device_type:
        return jsonify({
            "status": "error",
            "message": "All device fields are required."
        }), 400

    cursor = None

    try:
        cursor = mysql.connection.cursor()

        cursor.execute("""
            INSERT INTO devices
            (device_name, ip_address, device_type, status)
            VALUES (%s, %s, %s, %s)
        """, (device_name, ip_address, device_type, "Online"))

        mysql.connection.commit()

        new_device_id = cursor.lastrowid
        cursor.close()

        return jsonify({
            "status": "success",
            "message": "Device added successfully!",
            "device_id": new_device_id
        }), 201

    except Exception as e:
        mysql.connection.rollback()

        if cursor:
            cursor.close()

        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500
    
# DELETE: Remove a device
@device_bp.route("/api/devices/<int:device_id>", methods=["DELETE"])
def delete_device(device_id):
    cursor = None

    try:
        cursor = mysql.connection.cursor()

        cursor.execute(
            "DELETE FROM devices WHERE id = %s",
            (device_id,)
        )

        mysql.connection.commit()

        if cursor.rowcount == 0:
            return jsonify({
                "status": "error",
                "message": "Device not found."
            }), 404

        return jsonify({
            "status": "success",
            "message": "Device deleted successfully!"
        })

    except Exception as e:
        mysql.connection.rollback()

        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

    finally:
        if cursor:
            cursor.close()

# PUT: Update an existing device
@device_bp.route("/api/devices/<int:device_id>", methods=["PUT"])
def update_device(device_id):
    data = request.get_json(silent=True) or {}

    device_name = data.get("device_name", "").strip()
    ip_address = data.get("ip_address", "").strip()
    device_type = data.get("device_type", "").strip()

    if not device_name or not ip_address or not device_type:
        return jsonify({
            "status": "error",
            "message": "All device fields are required."
        }), 400

    cursor = None

    try:
        cursor = mysql.connection.cursor()

        cursor.execute("""
            UPDATE devices
            SET device_name = %s,
                ip_address = %s,
                device_type = %s
            WHERE id = %s
        """, (device_name, ip_address, device_type, device_id))

        mysql.connection.commit()

        if cursor.rowcount == 0:
            cursor.execute(
                "SELECT id FROM devices WHERE id = %s",
                (device_id,)
            )
            if not cursor.fetchone():
                return jsonify({
                    "status": "error",
                    "message": "Device not found."
                }), 404

        return jsonify({
            "status": "success",
            "message": "Device updated successfully!"
        })

    except Exception as e:
        mysql.connection.rollback()
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

    finally:
        if cursor:
            cursor.close()
           

