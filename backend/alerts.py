
"""
SentinelAI V4.3
Persistent Security Alert Engine
"""

import json
import sqlite3
import time

from pathlib import Path
from contextlib import closing
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel


router = APIRouter(prefix="/api/alerts")

DB = Path(__file__).resolve().parent / "alerts.db"

MAX_ALERTS = 20000


# ==========================================
# DATABASE INITIALIZATION
# ==========================================

def connect():

    db = sqlite3.connect(DB, timeout=10)

    db.row_factory = sqlite3.Row

    return db


def initialize():

    with closing(connect()) as db, db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                severity TEXT NOT NULL,
                score REAL NOT NULL,
                status TEXT NOT NULL DEFAULT 'New',
                event TEXT NOT NULL,
                updated REAL NOT NULL
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_alert_status
            ON alerts(status)
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_alert_severity
            ON alerts(severity)
        """)


# ==========================================
# AUTOMATIC ALERT GENERATION
# ==========================================

def create_alert(flow):

    if flow.get("status") != "Suspicious":
        return None

    score = float(flow["score"])

    severity = flow.get("severity", "Medium")

    timestamp = float(
        flow.get("timestamp", time.time())
    )

    initialize()

    with closing(connect()) as db, db:

        cursor = db.execute(
            """
            INSERT INTO alerts
            (
                timestamp,
                severity,
                score,
                status,
                event,
                updated
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                severity,
                score,
                "New",
                json.dumps(flow),
                time.time()
            )
        )

        alert_id = cursor.lastrowid

        # Keep the latest 20,000 alerts

        db.execute("""
            DELETE FROM alerts
            WHERE id IN (
                SELECT id FROM alerts
                ORDER BY id DESC
                LIMIT -1 OFFSET ?
            )
        """, (MAX_ALERTS,))

    return alert_id


# ==========================================
# FORMAT DATABASE RESPONSE
# ==========================================

def format_alert(row):

    event = json.loads(row["event"])

    return {
        **event,
        "id": row["id"],
        "timestamp": row["timestamp"],
        "severity": row["severity"],
        "score": row["score"],
        "alert_status": row["status"],
        "updated": row["updated"],
        "experimental": True
    }


# ==========================================
# GET SECURITY ALERTS
# ==========================================

@router.get("")
def get_alerts(
    limit: int = Query(200, ge=1, le=1000),
    severity: Literal[
        "All", "Critical", "High", "Medium"
    ] = "All",
    status: Literal[
        "All", "New", "Investigating", "Resolved"
    ] = "All"
):

    initialize()

    conditions = []
    params = []

    if severity != "All":

        conditions.append("severity = ?")
        params.append(severity)

    if status != "All":

        conditions.append("status = ?")
        params.append(status)

    where = ""

    if conditions:

        where = " WHERE " + " AND ".join(conditions)

    params.append(limit)

    with closing(connect()) as db:

        rows = db.execute(
            f"""
            SELECT * FROM alerts
            {where}
            ORDER BY id DESC
            LIMIT ?
            """,
            params
        ).fetchall()

    return {
        "alerts": [
            format_alert(row) for row in rows
        ]
    }


# ==========================================
# ALERT SUMMARY
# ==========================================

@router.get("/summary")
def alert_summary():

    initialize()

    with closing(connect()) as db:

        row = db.execute("""
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN severity = 'Critical'
                    THEN 1 ELSE 0 END) AS critical,
                SUM(CASE WHEN severity = 'High'
                    THEN 1 ELSE 0 END) AS high,
                SUM(CASE WHEN severity = 'Medium'
                    THEN 1 ELSE 0 END) AS medium,
                SUM(CASE WHEN status = 'New'
                    THEN 1 ELSE 0 END) AS new,
                SUM(CASE WHEN status = 'Investigating'
                    THEN 1 ELSE 0 END) AS investigating,
                SUM(CASE WHEN status = 'Resolved'
                    THEN 1 ELSE 0 END) AS resolved
            FROM alerts
        """).fetchone()

    return {
        key: row[key] or 0
        for key in row.keys()
    }


# ==========================================
# INDIVIDUAL ALERT DETAILS
# ==========================================

@router.get("/{alert_id}")
def get_alert(alert_id: int):

    initialize()

    with closing(connect()) as db:

        row = db.execute(
            "SELECT * FROM alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()

    if row is None:

        raise HTTPException(
            404,
            "Alert not found"
        )

    return format_alert(row)


# ==========================================
# UPDATE INVESTIGATION STATUS
# ==========================================

class AlertStatusRequest(BaseModel):

    status: Literal[
        "New",
        "Investigating",
        "Resolved"
    ]


@router.post("/{alert_id}/status")
def update_alert_status(
    alert_id: int,
    req: AlertStatusRequest
):

    initialize()

    with closing(connect()) as db, db:

        cursor = db.execute(
            """
            UPDATE alerts
            SET status = ?, updated = ?
            WHERE id = ?
            """,
            (
                req.status,
                time.time(),
                alert_id
            )
        )

        if cursor.rowcount == 0:

            raise HTTPException(
                404,
                "Alert not found"
            )

    return {
        "id": alert_id,
        "alert_status": req.status
    }
