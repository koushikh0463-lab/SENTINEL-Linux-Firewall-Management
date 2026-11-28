
import sqlite3
from pathlib import Path
from datetime import datetime


BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = DATABASE_DIR / "sentinel.db"


def get_connection():
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_logs (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                event_type TEXT NOT NULL,

                description TEXT NOT NULL,

                status TEXT NOT NULL,

                timestamp TEXT NOT NULL

            )
        """)

        connection.commit()


def add_log(event_type, description, status="SUCCESS"):

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    with get_connection() as connection:

        connection.execute("""
            INSERT INTO security_logs (
                event_type,
                description,
                status,
                timestamp
            )
            VALUES (?, ?, ?, ?)
        """, (
            event_type,
            description,
            status,
            timestamp
        ))

        connection.commit()


def get_logs(limit=100):

    limit = max(1, min(int(limit), 500))

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT id, event_type, description, status, timestamp
            FROM security_logs
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]


def get_log_count():

    with get_connection() as connection:

        result = connection.execute("""
            SELECT COUNT(*) AS total
            FROM security_logs
        """).fetchone()

        return result["total"]
