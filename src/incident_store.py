import sqlite3
from pathlib import Path
from datetime import datetime, timezone

PROJECT_DIR = Path(__file__).resolve().parent.parent

DATABASE_DIR = PROJECT_DIR / "reports" / "incidents"
DATABASE_FILE = DATABASE_DIR / "incident_tracking.db"


# --------------------------------------------------
# DATABASE CONNECTION
# --------------------------------------------------

def get_connection():
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_FILE)
    connection.row_factory = sqlite3.Row

    return connection


def get_current_timestamp():
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------
# ACTIVITY LOG HELPER
# --------------------------------------------------

def record_activity(
    connection,
    alert_id,
    activity_type,
    description,
    previous_value="",
    new_value=""
):
    connection.execute("""
        INSERT INTO incident_activity (
            alert_id,
            activity_type,
            description,
            previous_value,
            new_value,
            performed_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        alert_id,
        activity_type,
        description,
        str(previous_value),
        str(new_value),
        get_current_timestamp()
    ))


# --------------------------------------------------
# DATABASE INITIALIZATION
# --------------------------------------------------

def initialize_database():
    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL UNIQUE,
                prediction TEXT NOT NULL,
                triage_priority TEXT NOT NULL,
                attack_score REAL NOT NULL,
                status TEXT NOT NULL DEFAULT 'New',
                analyst_notes TEXT DEFAULT '',
                recommended_actions TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                activity_type TEXT NOT NULL,
                description TEXT NOT NULL,
                previous_value TEXT DEFAULT '',
                new_value TEXT DEFAULT '',
                performed_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_activity_alert_id
            ON incident_activity(alert_id)
        """)

    print("Incident database initialized.")
    print("Incident activity log initialized.")
    print("Database location:", DATABASE_FILE)


# --------------------------------------------------
# SAVE OR UPDATE INCIDENT
# --------------------------------------------------

def save_incident(
    alert_id,
    prediction,
    triage_priority,
    attack_score,
    status="New",
    analyst_notes="",
    recommended_actions=""
):
    now = get_current_timestamp()

    new_values = {
        "prediction": str(prediction),
        "triage_priority": str(triage_priority),
        "attack_score": float(attack_score),
        "status": str(status),
        "analyst_notes": str(analyst_notes),
        "recommended_actions": str(recommended_actions)
    }

    with get_connection() as connection:

        existing = connection.execute("""
            SELECT * FROM incidents
            WHERE alert_id = ?
        """, (alert_id,)).fetchone()

        if existing is None:

            connection.execute("""
                INSERT INTO incidents (
                    alert_id,
                    prediction,
                    triage_priority,
                    attack_score,
                    status,
                    analyst_notes,
                    recommended_actions,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert_id,
                new_values["prediction"],
                new_values["triage_priority"],
                new_values["attack_score"],
                new_values["status"],
                new_values["analyst_notes"],
                new_values["recommended_actions"],
                now,
                now
            ))

            record_activity(
                connection,
                alert_id,
                "Incident Created",
                "A new incident record was created.",
                "",
                new_values["status"]
            )

            return

        # Track changes to existing incident records.
        change_fields = [
            ("status", "Status Changed"),
            ("analyst_notes", "Analyst Notes Updated"),
            ("recommended_actions", "Recommended Actions Updated"),
            ("triage_priority", "Triage Priority Changed"),
            ("attack_score", "Attack Score Updated"),
            ("prediction", "Prediction Updated")
        ]

        for field, activity_type in change_fields:

            old_value = existing[field]
            new_value = new_values[field]

            if old_value != new_value:

                record_activity(
                    connection,
                    alert_id,
                    activity_type,
                    f"{field.replace('_', ' ').title()} was updated.",
                    old_value,
                    new_value
                )

        connection.execute("""
            UPDATE incidents
            SET
                prediction = ?,
                triage_priority = ?,
                attack_score = ?,
                status = ?,
                analyst_notes = ?,
                recommended_actions = ?,
                updated_at = ?
            WHERE alert_id = ?
        """, (
            new_values["prediction"],
            new_values["triage_priority"],
            new_values["attack_score"],
            new_values["status"],
            new_values["analyst_notes"],
            new_values["recommended_actions"],
            now,
            alert_id
        ))


# --------------------------------------------------
# RETRIEVE INCIDENT
# --------------------------------------------------

def get_incident(alert_id):
    with get_connection() as connection:

        result = connection.execute("""
            SELECT *
            FROM incidents
            WHERE alert_id = ?
        """, (alert_id,)).fetchone()

    return dict(result) if result else None


def get_all_incidents():
    with get_connection() as connection:

        results = connection.execute("""
            SELECT *
            FROM incidents
            ORDER BY updated_at DESC
        """).fetchall()

    return pd_rows(results)


# --------------------------------------------------
# RETRIEVE INCIDENT ACTIVITY HISTORY
# --------------------------------------------------

def get_incident_activity(alert_id):
    with get_connection() as connection:

        results = connection.execute("""
            SELECT *
            FROM incident_activity
            WHERE alert_id = ?
            ORDER BY performed_at DESC, id DESC
        """, (alert_id,)).fetchall()

    return pd_rows(results)


def get_all_activity():
    with get_connection() as connection:

        results = connection.execute("""
            SELECT *
            FROM incident_activity
            ORDER BY performed_at DESC, id DESC
        """).fetchall()

    return pd_rows(results)


# --------------------------------------------------
# CONVERT SQLITE ROWS
# --------------------------------------------------

def pd_rows(results):
    return [dict(row) for row in results]


# --------------------------------------------------
# DIRECT EXECUTION
# --------------------------------------------------

if __name__ == "__main__":

    initialize_database()

    print("\nDatabase tables:")
    print("- incidents")
    print("- incident_activity")

    print("\nActivity log functions:")
    print("- get_incident_activity(alert_id)")
    print("- get_all_activity()")