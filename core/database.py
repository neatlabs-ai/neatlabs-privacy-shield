"""
PRIVACY SHIELD™ — Persistent Database Layer
SQLite-backed threat history, score trending, and scan metadata
NEATLABS™
"""

import sqlite3
import os
import threading
from datetime import datetime, timedelta
from typing import List, Optional, Dict

DB_PATH = os.path.join(os.path.expanduser("~"), ".privacy_shield_v2.db")


class ShieldDB:
    """Thread-safe SQLite wrapper for persistent Privacy Shield data."""

    def __init__(self, path: str = DB_PATH):
        self.path  = path
        self._lock = threading.Lock()
        self._init()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        return c

    def _init(self):
        with self._lock:
            with self._conn() as c:
                c.executescript("""
                CREATE TABLE IF NOT EXISTS threat_events (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_hash  TEXT UNIQUE,
                    ts          TEXT NOT NULL,
                    severity    TEXT NOT NULL,
                    category    TEXT NOT NULL,
                    title       TEXT NOT NULL,
                    detail      TEXT,
                    source      TEXT,
                    mitigated   INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS score_history (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts              TEXT NOT NULL,
                    score           INTEGER NOT NULL,
                    network_score   INTEGER DEFAULT 50,
                    process_score   INTEGER DEFAULT 50,
                    breach_score    INTEGER DEFAULT 50,
                    broker_score    INTEGER DEFAULT 50,
                    threat_count    INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS firewall_rules (
                    id       INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts       TEXT NOT NULL,
                    port     INTEGER,
                    process  TEXT,
                    rule_cmd TEXT NOT NULL,
                    applied  INTEGER DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_threats_ts   ON threat_events(ts);
                CREATE INDEX IF NOT EXISTS idx_threats_sev  ON threat_events(severity);
                CREATE INDEX IF NOT EXISTS idx_score_ts     ON score_history(ts);
                """)

    # ── Threat events ────────────────────────────────────────────────────────

    def insert_threat(self, event_hash: str, severity: str, category: str,
                      title: str, detail: str = "", source: str = "") -> bool:
        """Insert threat — returns True if new, False if already known."""
        with self._lock:
            try:
                with self._conn() as c:
                    c.execute("""
                        INSERT OR IGNORE INTO threat_events
                        (event_hash, ts, severity, category, title, detail, source)
                        VALUES (?,?,?,?,?,?,?)
                    """, (event_hash, datetime.now().isoformat(),
                          severity, category, title, detail, source))
                    return c.execute(
                        "SELECT changes()").fetchone()[0] > 0
            except Exception:
                return False

    def get_threats(self, days: int = 7, severity: str = None,
                    limit: int = 500) -> List[Dict]:
        """Fetch threats from the last N days."""
        since = (datetime.now() - timedelta(days=days)).isoformat()
        with self._lock:
            try:
                with self._conn() as c:
                    if severity:
                        rows = c.execute("""
                            SELECT * FROM threat_events
                            WHERE ts >= ? AND severity = ?
                            ORDER BY ts DESC LIMIT ?
                        """, (since, severity, limit)).fetchall()
                    else:
                        rows = c.execute("""
                            SELECT * FROM threat_events
                            WHERE ts >= ?
                            ORDER BY ts DESC LIMIT ?
                        """, (since, limit)).fetchall()
                return [dict(r) for r in rows]
            except Exception:
                return []

    def get_threat_counts(self, days: int = 30) -> Dict:
        """Category/severity breakdown for the last N days."""
        since = (datetime.now() - timedelta(days=days)).isoformat()
        with self._lock:
            try:
                with self._conn() as c:
                    rows = c.execute("""
                        SELECT severity, category, COUNT(*) as cnt
                        FROM threat_events WHERE ts >= ?
                        GROUP BY severity, category
                    """, (since,)).fetchall()
                result = {"critical":0,"warning":0,"info":0,"by_category":{}}
                for r in rows:
                    result[r["severity"]] = result.get(r["severity"],0) + r["cnt"]
                    cat = r["category"]
                    result["by_category"][cat] = result["by_category"].get(cat,0) + r["cnt"]
                return result
            except Exception:
                return {"critical":0,"warning":0,"info":0,"by_category":{}}

    def mark_mitigated(self, event_hash: str):
        with self._lock:
            try:
                with self._conn() as c:
                    c.execute("UPDATE threat_events SET mitigated=1 WHERE event_hash=?",
                              (event_hash,))
            except Exception:
                pass

    # ── Score history ────────────────────────────────────────────────────────

    def insert_score(self, score: int, network: int, process: int,
                     breach: int, broker: int, threat_count: int = 0):
        with self._lock:
            try:
                with self._conn() as c:
                    c.execute("""
                        INSERT INTO score_history
                        (ts, score, network_score, process_score,
                         breach_score, broker_score, threat_count)
                        VALUES (?,?,?,?,?,?,?)
                    """, (datetime.now().isoformat(), score, network,
                          process, breach, broker, threat_count))
            except Exception:
                pass

    def get_score_history(self, days: int = 30) -> List[Dict]:
        since = (datetime.now() - timedelta(days=days)).isoformat()
        with self._lock:
            try:
                with self._conn() as c:
                    rows = c.execute("""
                        SELECT * FROM score_history
                        WHERE ts >= ?
                        ORDER BY ts ASC
                    """, (since,)).fetchall()
                return [dict(r) for r in rows]
            except Exception:
                return []

    def get_latest_scores(self, n: int = 10) -> List[Dict]:
        with self._lock:
            try:
                with self._conn() as c:
                    rows = c.execute("""
                        SELECT * FROM score_history
                        ORDER BY ts DESC LIMIT ?
                    """, (n,)).fetchall()
                return [dict(r) for r in reversed(rows)]
            except Exception:
                return []

    def get_score_trend(self) -> str:
        """Returns 'up', 'down', 'stable', or 'new'."""
        recent = self.get_latest_scores(6)
        if len(recent) < 3:
            return "new"
        first = sum(r["score"] for r in recent[:3]) / 3
        last  = sum(r["score"] for r in recent[-3:]) / 3
        diff  = last - first
        if diff >= 5:   return "up"
        if diff <= -5:  return "down"
        return "stable"

    # ── Firewall rules ───────────────────────────────────────────────────────

    def log_firewall_rule(self, port: int, process: str, rule_cmd: str, applied: bool = False):
        with self._lock:
            try:
                with self._conn() as c:
                    c.execute("""
                        INSERT INTO firewall_rules (ts, port, process, rule_cmd, applied)
                        VALUES (?,?,?,?,?)
                    """, (datetime.now().isoformat(), port, process, rule_cmd, int(applied)))
            except Exception:
                pass

    def get_firewall_rules(self) -> List[Dict]:
        with self._lock:
            try:
                with self._conn() as c:
                    rows = c.execute("""
                        SELECT * FROM firewall_rules ORDER BY ts DESC
                    """).fetchall()
                return [dict(r) for r in rows]
            except Exception:
                return []

    # ── Stats ────────────────────────────────────────────────────────────────

    def get_summary_stats(self) -> Dict:
        with self._lock:
            try:
                with self._conn() as c:
                    total    = c.execute("SELECT COUNT(*) FROM threat_events").fetchone()[0]
                    critical = c.execute(
                        "SELECT COUNT(*) FROM threat_events WHERE severity='critical'").fetchone()[0]
                    scores   = c.execute(
                        "SELECT AVG(score), MAX(score), MIN(score) FROM score_history").fetchone()
                    days     = c.execute("""
                        SELECT CAST(julianday('now') - julianday(MIN(ts)) AS INTEGER)
                        FROM threat_events
                    """).fetchone()[0] or 0
                return {
                    "total_threats": total,
                    "critical_threats": critical,
                    "avg_score": round(scores[0] or 0, 1),
                    "best_score": scores[1] or 0,
                    "worst_score": scores[2] or 0,
                    "days_monitored": days,
                }
            except Exception:
                return {"total_threats":0,"critical_threats":0,
                        "avg_score":0,"best_score":0,"worst_score":0,"days_monitored":0}

    def purge_old_records(self, keep_days: int = 90):
        """Keep DB lean — purge data older than keep_days."""
        cutoff = (datetime.now() - timedelta(days=keep_days)).isoformat()
        with self._lock:
            try:
                with self._conn() as c:
                    c.execute("DELETE FROM threat_events WHERE ts < ?", (cutoff,))
                    c.execute("DELETE FROM score_history WHERE ts < ?", (cutoff,))
                    c.execute("VACUUM")
            except Exception:
                pass
