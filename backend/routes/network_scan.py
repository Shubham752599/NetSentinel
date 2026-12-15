
from flask import Blueprint, jsonify, request
import os
import hmac
import subprocess
import platform
import re
import ipaddress
from datetime import datetime
from database.db import mysql

network_scan_bp = Blueprint("network_scan", __name__)


def get_network_devices():
    devices = []

    system = platform.system()

    try:
        if system == "Windows":
            output = subprocess.check_output(
                ["arp", "-a"],
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=10
            )
        else:
            output = subprocess.check_output(
                ["arp", "-a"],
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=10
            )

    except (FileNotFoundError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired) as error:
        print(f"ARP scan unavailable: {error}")
        return devices

    for line in output.splitlines():
        match = re.search(
            r"(\d{1,3}(?:\.\d{1,3}){3}).*?"
            r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}|"
            r"[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})",
            line
        )

        if not match:
            continue

        ip = match.group(1)
        mac = match.group(2).replace("-", ":").upper()

        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            continue

        if (
            not ip_obj.is_private
            or ip_obj.is_multicast
            or ip_obj.is_loopback
            or ip_obj.is_unspecified
            or ip.endswith(".255")
            or mac == "FF:FF:FF:FF:FF:FF"
        ):
            continue

        devices.append({
            "ip_address": ip,
            "mac_address": mac,
            "entry_type": "dynamic"
        })

    return devices



@network_scan_bp.route("/api/network/scan", methods=["GET"])
def scan_network():
    cursor = None

    try:
        devices = get_network_devices()
        scan_time = datetime.now()

        cursor = mysql.connection.cursor()

        # Get previous device records
        cursor.execute("""
            SELECT mac_address, last_status
            FROM network_devices
        """)

        previous_records = {
            row[0]: row[1]
            for row in cursor.fetchall()
        }

        current_macs = {
            device["mac_address"]
            for device in devices
        }

        events = []

        # Mark devices not found in this scan
        cursor.execute("""
            UPDATE network_devices
            SET last_status = 'Not seen in latest scan'
        """)

        for device in devices:
            mac = device["mac_address"]
            ip = device["ip_address"]

            previous_status = previous_records.get(mac)

            if previous_status is None:
                event_type = "NEW_DEVICE"

                events.append({
                    "event_type": event_type,
                    "mac_address": mac,
                    "ip_address": ip
                })

            elif previous_status != "Seen":
                event_type = "SEEN_AGAIN"

                events.append({
                    "event_type": event_type,
                    "mac_address": mac,
                    "ip_address": ip
                })

            # Insert or update device
            cursor.execute("""
                INSERT INTO network_devices
                (mac_address, ip_address, first_seen, last_seen, last_status)
                VALUES (%s, %s, %s, %s, 'Seen')
                ON DUPLICATE KEY UPDATE
                    ip_address = VALUES(ip_address),
                    last_seen = VALUES(last_seen),
                    last_status = 'Seen'
            """, (mac, ip, scan_time, scan_time))

            # Save detection event and create alert
            if previous_status is None or previous_status != "Seen":
                cursor.execute("""
                    INSERT INTO network_device_events
                    (mac_address, ip_address, event_type, event_time)
                    VALUES (%s, %s, %s, %s)
                """, (mac, ip, event_type, scan_time))

                if event_type == "NEW_DEVICE":
                    title = "New Network Device Detected"
                    message = f"New device detected. IP: {ip}, MAC: {mac}"
                else:
                    title = "Network Device Seen Again"
                    message = f"A previously unseen device appeared again. IP: {ip}, MAC: {mac}"

                cursor.execute("""
                    INSERT INTO alerts (title, message, severity)
                    VALUES (%s, %s, %s)
                """, (title, message, "Medium"))

        # Save scan history
        cursor.execute("""
            INSERT INTO network_scan_history
            (scan_time, total_devices, discovery_method)
            VALUES (%s, %s, %s)
        """, (scan_time, len(devices), "ARP cache"))

        mysql.connection.commit()

        return jsonify({
            "status": "success",
            "message": "Network discovery completed.",
            "scan_time": scan_time.isoformat(),
            "total_devices": len(devices),
            "devices": [
                {
                    **device,
                    "status": "Seen"
                }
                for device in devices
            ],
            "events": events,
            "discovery_method": "ARP cache"
        })

    except Exception as error:
        mysql.connection.rollback()

        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500

    finally:
        if cursor:
            cursor.close()

@network_scan_bp.route("/api/network/sync", methods=["POST"])
def sync_local_network():
    expected_token = os.getenv("LOCAL_SCANNER_TOKEN")
    provided_token = request.headers.get("X-Scanner-Token", "")

    if not expected_token or not hmac.compare_digest(
        expected_token, provided_token
    ):
        return jsonify({
            "status": "error",
            "message": "Unauthorized scanner request."
        }), 401

    data = request.get_json(silent=True) or {}
    devices = data.get("devices", [])

    if not isinstance(devices, list) or len(devices) > 256:
        return jsonify({
            "status": "error",
            "message": "Invalid devices list."
        }), 400

    cursor = None

    try:
        scan_time = datetime.now()
        valid_devices = []

        for device in devices:
            if not isinstance(device, dict):
                continue

            ip = device.get("ip_address", "")
            mac = device.get("mac_address", "").replace("-", ":").upper()

            try:
                ip_obj = ipaddress.ip_address(ip)
            except (ValueError, TypeError):
                continue

            if not ip_obj.is_private or ip_obj.is_multicast:
                continue

            if not re.fullmatch(
                r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", mac
            ):
                continue

            if mac == "FF:FF:FF:FF:FF:FF":
                continue

            valid_devices.append({
                "ip_address": str(ip_obj),
                "mac_address": mac
            })

        cursor = mysql.connection.cursor()

        cursor.execute("""
            SELECT mac_address, last_status
            FROM network_devices
        """)

        previous_records = {
            row[0]: row[1]
            for row in cursor.fetchall()
        }

        events = []

        for device in valid_devices:
            mac = device["mac_address"]
            ip = device["ip_address"]

            previous_status = previous_records.get(mac)

            cursor.execute("""
                INSERT INTO network_devices
                (mac_address, ip_address, first_seen, last_seen, last_status)
                VALUES (%s, %s, %s, %s, 'Seen')
                ON DUPLICATE KEY UPDATE
                    ip_address = VALUES(ip_address),
                    last_seen = VALUES(last_seen),
                    last_status = 'Seen'
            """, (mac, ip, scan_time, scan_time))

            if previous_status is None or previous_status != "Seen":
                event_type = (
                    "NEW_DEVICE"
                    if previous_status is None
                    else "SEEN_AGAIN"
                )

                cursor.execute("""
                    INSERT INTO network_device_events
                    (mac_address, ip_address, event_type, event_time)
                    VALUES (%s, %s, %s, %s)
                """, (mac, ip, event_type, scan_time))

                events.append({
                    "event_type": event_type,
                    "ip_address": ip,
                    "mac_address": mac
                })

                cursor.execute("""
                    INSERT INTO alerts (title, message, severity)
                    VALUES (%s, %s, %s)
                """, (
                    "New Local Network Device Detected",
                    f"Device detected. IP: {ip}, MAC: {mac}",
                    "Medium"
                ))

        cursor.execute("""
            INSERT INTO network_scan_history
            (scan_time, total_devices, discovery_method)
            VALUES (%s, %s, %s)
        """, (
            scan_time,
            len(valid_devices),
            "Windows Local Scanner"
        ))

        mysql.connection.commit()

        return jsonify({
            "status": "success",
            "message": "Local devices synced successfully.",
            "total_devices": len(valid_devices),
            "devices": valid_devices,
            "events": events
        })

    except Exception as error:
        mysql.connection.rollback()
        print(f"Local scanner sync error: {error}")

        return jsonify({
            "status": "error",
            "message": "Could not sync local devices."
        }), 500

    finally:
        if cursor:
            cursor.close()

@network_scan_bp.route("/api/network/devices", methods=["GET"])
def get_synced_network_devices():
    cursor = None

    try:
        cursor = mysql.connection.cursor()

        cursor.execute("""
            SELECT
                mac_address,
                ip_address,
                first_seen,
                last_seen,
                last_status
            FROM network_devices
            ORDER BY last_seen DESC
        """)

        rows = cursor.fetchall()

        devices = []

        for row in rows:
            devices.append({
                "mac_address": row[0],
                "ip_address": row[1],
                "first_seen": str(row[2]) if row[2] else None,
                "last_seen": str(row[3]) if row[3] else None,
                "status": row[4]
            })

        return jsonify({
            "status": "success",
            "total_devices": len(devices),
            "devices": devices
        })

    except Exception as error:
        print(f"Fetch network devices error: {error}")

        return jsonify({
            "status": "error",
            "message": "Could not fetch network devices."
        }), 500

    finally:
        if cursor:
            cursor.close()
