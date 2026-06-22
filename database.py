import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DATABASE_PATH", BASE_DIR / "instance" / "bughunter.db"))


def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with _connect() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                metadata TEXT NOT NULL DEFAULT '{}',
                ai_summary TEXT
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'Uncategorized',
                description TEXT NOT NULL,
                evidence TEXT NOT NULL,
                remediation TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            );
            """
        )
        finding_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(findings)").fetchall()
        }
        if "category" not in finding_columns:
            db.execute(
                "ALTER TABLE findings ADD COLUMN category TEXT NOT NULL DEFAULT 'Uncategorized'"
            )
        existing = db.execute("SELECT id FROM users WHERE username = ?", ("admin",)).fetchone()
        if not existing:
            password = os.getenv("DEFAULT_ADMIN_PASSWORD", "admin123")
            db.execute(
                "INSERT INTO users(username, password_hash) VALUES (?, ?)",
                ("admin", generate_password_hash(password)),
            )


def verify_user(username, password):
    with _connect() as db:
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return bool(user and check_password_hash(user["password_hash"], password))


def create_scan(scan_type, target, created_by):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connect() as db:
        cursor = db.execute(
            "INSERT INTO scans(scan_type, target, status, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
            (scan_type, target, "running", created_by, now),
        )
        return cursor.lastrowid


def save_findings(scan_id, findings, metadata, status="completed"):
    with _connect() as db:
        db.execute(
            "UPDATE scans SET status = ?, metadata = ? WHERE id = ?",
            (status, json.dumps(metadata), scan_id),
        )
        for item in findings:
            db.execute(
                """INSERT INTO findings
                   (scan_id, rule_id, title, severity, category, description, evidence, remediation)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    scan_id,
                    item["rule_id"],
                    item["title"],
                    item["severity"],
                    item.get("category", "Uncategorized"),
                    item["description"],
                    json.dumps(item.get("evidence", {})),
                    item["remediation"],
                ),
            )


def get_scan(scan_id):
    with _connect() as db:
        scan = db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            return None
        findings = db.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY CASE severity "
            "WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 "
            "WHEN 'Low' THEN 4 ELSE 5 END, id",
            (scan_id,),
        ).fetchall()
    result = dict(scan)
    result["metadata"] = json.loads(result["metadata"] or "{}")
    result["ai_analysis"] = None
    if result.get("ai_summary"):
        try:
            parsed_analysis = json.loads(result["ai_summary"])
            if isinstance(parsed_analysis, dict):
                result["ai_analysis"] = parsed_analysis
        except (json.JSONDecodeError, TypeError):
            pass
    result["findings"] = []
    for row in findings:
        finding = dict(row)
        finding["evidence"] = json.loads(finding["evidence"] or "{}")
        result["findings"].append(finding)
    return result


def list_recent_scans(limit=10):
    with _connect() as db:
        rows = db.execute(
            """SELECT s.*, COUNT(f.id) AS finding_count
               FROM scans s LEFT JOIN findings f ON f.scan_id = s.id
               GROUP BY s.id ORDER BY s.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_dashboard_stats():
    with _connect() as db:
        scans = db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        findings = db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        high = db.execute(
            "SELECT COUNT(*) FROM findings WHERE severity IN ('Critical', 'High')"
        ).fetchone()[0]
    return {"scans": scans, "findings": findings, "high": high}


def save_ai_summary(scan_id, summary):
    stored = json.dumps(summary) if isinstance(summary, dict) else summary
    with _connect() as db:
        db.execute("UPDATE scans SET ai_summary = ? WHERE id = ?", (stored, scan_id))
