"""SQLite persistence layer for VulnHunter.

Tables:
  users      — auth accounts (bcrypt-hashed passwords)
  scans      — one row per engagement, with JSON blobs for results
  findings   — flattened findings for querying / diff mode
  templates  — saved scan templates
  vault      — Fernet-encrypted credential entries
"""
import sqlite3
import json
import time
from contextlib import contextmanager

from config import DB_PATH


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    pw_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    created REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    intensity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    risk_score INTEGER DEFAULT 0,
    started REAL,
    finished REAL,
    results_json TEXT,
    owner TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    plugin TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    detail TEXT,
    host TEXT,
    port INTEGER,
    cve TEXT,
    owasp TEXT,
    mitre TEXT,
    fingerprint TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    intensity TEXT NOT NULL,
    plugins_json TEXT NOT NULL,
    created REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS vault (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT UNIQUE NOT NULL,
    blob TEXT NOT NULL,
    created REAL NOT NULL
);
"""


@contextmanager
def connect():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with connect() as c:
        c.executescript(SCHEMA)


# ── Scans ───────────────────────────────────────────────────────────────────
def create_scan(target, intensity, owner):
    with connect() as c:
        cur = c.execute(
            "INSERT INTO scans (target, intensity, status, started, owner) "
            "VALUES (?,?,?,?,?)",
            (target, intensity, "running", time.time(), owner),
        )
        return cur.lastrowid


def finish_scan(scan_id, risk_score, results):
    with connect() as c:
        c.execute(
            "UPDATE scans SET status=?, risk_score=?, finished=?, results_json=? WHERE id=?",
            ("complete", risk_score, time.time(), json.dumps(results), scan_id),
        )


def fail_scan(scan_id, error):
    with connect() as c:
        c.execute(
            "UPDATE scans SET status=?, finished=?, results_json=? WHERE id=?",
            ("failed", time.time(), json.dumps({"error": error}), scan_id),
        )


def add_finding(scan_id, f):
    with connect() as c:
        c.execute(
            "INSERT INTO findings (scan_id, plugin, title, severity, detail, host, port, "
            "cve, owasp, mitre, fingerprint) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                scan_id, f.get("plugin"), f.get("title"), f.get("severity", "info"),
                f.get("detail"), f.get("host"), f.get("port"), f.get("cve"),
                f.get("owasp"), f.get("mitre"), f.get("fingerprint"),
            ),
        )


def get_scan(scan_id):
    with connect() as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return dict(row) if row else None


def list_scans(limit=100):
    with connect() as c:
        rows = c.execute(
            "SELECT id, target, intensity, status, risk_score, started, finished "
            "FROM scans ORDER BY id DESC LIMIT ?", (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_findings(scan_id):
    with connect() as c:
        rows = c.execute(
            "SELECT * FROM findings WHERE scan_id=? ORDER BY "
            "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END", (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def fingerprints_for_target(target, exclude_scan_id=None):
    """Return fingerprints from the most recent completed scan of a target
    (for diff mode)."""
    with connect() as c:
        q = ("SELECT id FROM scans WHERE target=? AND status='complete' "
             "AND id != ? ORDER BY id DESC LIMIT 1")
        row = c.execute(q, (target, exclude_scan_id or -1)).fetchone()
        if not row:
            return set()
        prev = row["id"]
        fps = c.execute("SELECT fingerprint FROM findings WHERE scan_id=?", (prev,)).fetchall()
        return {r["fingerprint"] for r in fps if r["fingerprint"]}


# ── Templates ────────────────────────────────────────────────────────────────
def save_template(name, intensity, plugins):
    with connect() as c:
        c.execute(
            "INSERT OR REPLACE INTO templates (name, intensity, plugins_json, created) "
            "VALUES (?,?,?,?)", (name, intensity, json.dumps(plugins), time.time()),
        )


def list_templates():
    with connect() as c:
        rows = c.execute("SELECT * FROM templates ORDER BY name").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["plugins"] = json.loads(d.pop("plugins_json"))
            out.append(d)
        return out
