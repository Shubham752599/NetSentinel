import re
from flask import Blueprint, jsonify, request, session
from werkzeug.security import generate_password_hash, check_password_hash
from database.db import mysql

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


def ensure_users_table():
    cursor = mysql.connection.cursor()
    try:
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(80) NOT NULL,
                email VARCHAR(255) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                role VARCHAR(20) NOT NULL DEFAULT 'user',
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """)
        mysql.connection.commit()
    finally:
        cursor.close()


def public_user(row):
    return {
        "id": row[0],
        "name": row[1],
        "email": row[2],
        "role": row[3],
        "created_at": str(row[4]) if row[4] else None,
    }


def fetch_user_by_id(user_id):
    cursor = mysql.connection.cursor()
    try:
        cursor.execute(
            "SELECT id, name, email, role, created_at FROM users WHERE id = %s",
            (user_id,),
        )
        return cursor.fetchone()
    finally:
        cursor.close()


@auth_bp.route("/signup", methods=["POST"])
def signup():
    data = request.get_json(silent=True) or {}
    name = data.get("name", "")
    email = data.get("email", "")
    password = data.get("password", "")

    if not all(isinstance(value, str) for value in (name, email, password)):
        return jsonify({"message": "Invalid registration details."}), 400

    name = name.strip()
    email = email.strip().lower()

    if not name or len(name) > 80:
        return jsonify({"message": "Name must be between 1 and 80 characters."}), 400
    if len(email) > 255 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({"message": "Enter a valid email address."}), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify({"message": "Password must be between 8 and 128 characters."}), 400

    cursor = None
    try:
        ensure_users_table()
        cursor = mysql.connection.cursor()
        cursor.execute(
            "INSERT INTO users (name, email, password_hash, role) VALUES (%s, %s, %s, 'user')",
            (name, email, generate_password_hash(password)),
        )
        mysql.connection.commit()
        user_id = cursor.lastrowid
        cursor.execute(
            "SELECT id, name, email, role, created_at FROM users WHERE id = %s",
            (user_id,),
        )
        row = cursor.fetchone()
        session.clear()
        session["user_id"] = user_id
        session["user_role"] = "user"
        session.permanent = True
        return jsonify({"message": "Account created successfully.", "user": public_user(row)}), 201
    except Exception as error:
        if cursor:
            mysql.connection.rollback()
        # Duplicate email is handled without exposing SQL details.
        if "duplicate" in str(error).lower() or "1062" in str(error):
            return jsonify({"message": "An account with this email already exists."}), 409
        print(f"Signup error: {error}")
        return jsonify({"message": "Could not create your account. Please try again."}), 500
    finally:
        if cursor:
            cursor.close()


@auth_bp.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "")
    password = data.get("password", "")

    if not isinstance(email, str) or not isinstance(password, str):
        return jsonify({"message": "Enter a valid email and password."}), 400

    email = email.strip().lower()
    if not email or not password or len(password) > 128:
        return jsonify({"message": "Enter a valid email and password."}), 400

    cursor = None
    try:
        ensure_users_table()
        cursor = mysql.connection.cursor()
        cursor.execute(
            "SELECT id, name, email, password_hash, role, created_at FROM users WHERE email = %s",
            (email,),
        )
        row = cursor.fetchone()
        if not row or not check_password_hash(row[3], password):
            return jsonify({"message": "Invalid email or password."}), 401

        session.clear()
        session["user_id"] = row[0]
        session["user_role"] = row[4]
        session.permanent = True
        user = {"id": row[0], "name": row[1], "email": row[2], "role": row[4], "created_at": str(row[5]) if row[5] else None}
        return jsonify({"message": "Login successful.", "user": user})
    except Exception as error:
        print(f"Login error: {error}")
        return jsonify({"message": "Could not sign in. Please try again."}), 500
    finally:
        if cursor:
            cursor.close()


@auth_bp.route("/me", methods=["GET"])
def me():
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"authenticated": False, "user": None})

    try:
        ensure_users_table()
        row = fetch_user_by_id(user_id)
        if not row:
            session.clear()
            return jsonify({"authenticated": False, "user": None})
        session["user_role"] = row[3]
        return jsonify({"authenticated": True, "user": public_user(row)})
    except Exception as error:
        print(f"Session lookup error: {error}")
        return jsonify({"message": "Could not verify your session."}), 500


@auth_bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"message": "Logged out successfully."})
