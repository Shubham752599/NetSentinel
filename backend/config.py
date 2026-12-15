
import os
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


class Config:
    MYSQL_HOST = os.getenv("MYSQL_HOST", "localhost")
    MYSQL_USER = os.getenv("MYSQL_USER", "root")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD")
    MYSQL_DB = os.getenv("MYSQL_DB", "netsentinel_db")
    MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306"))

    # Enable verified TLS only for cloud database connections.
    MYSQL_CUSTOM_OPTIONS = (
        {"ssl_mode": "REQUIRED"}
        if os.getenv("MYSQL_SSL", "false").lower() == "true"
        else {}
    )
