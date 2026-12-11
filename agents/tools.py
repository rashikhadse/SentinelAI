"""
tools.py - the database "tools" that SentinelAI agents are allowed to use.

Each function asks the database ONE clear question and returns a list of
dictionaries. Later these same functions become MCP tools / LangGraph tools.

Safety: the database is opened READ-ONLY, so an agent can never change
or delete evidence, even if the AI writes a bad query.
"""
import sqlite3
from pathlib import Path

DB_FILE = Path(__file__).resolve().parent.parent / "database" / "sentinel.db"


def _query(sql, params=()):
    uri = DB_FILE.as_uri() + "?mode=ro"            # read-only connection
    with sqlite3.connect(uri, uri=True) as conn:
        conn.row_factory = sqlite3.Row             # rows behave like dicts
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


# ---------- people and devices ------------------------------------------
def get_user_profile(user_id):
    """Who is this user, and which devices are registered to them?"""
    users = _query("SELECT * FROM users WHERE user_id = ?", (user_id,))
    if not users:
        return None
    profile = users[0]
    profile["devices"] = _query(
        "SELECT device_id, device_type, is_managed FROM devices WHERE assigned_user_id = ?",
        (user_id,))
    return profile


# ---------- alerts -------------------------------------------------------
def get_alerts(user_id=None, source_ip=None, start=None, end=None):
    """Alerts filtered by user and/or IP and/or time window."""
    sql, params = "SELECT * FROM security_alerts WHERE 1=1", []
    if user_id:
        sql += " AND user_id = ?"; params.append(user_id)
    if source_ip:
        sql += " AND source_ip = ?"; params.append(source_ip)
    if start:
        sql += " AND timestamp >= ?"; params.append(start)
    if end:
        sql += " AND timestamp <= ?"; params.append(end)
    return _query(sql + " ORDER BY timestamp", params)


def get_alert_evidence(alert_id):
    """The actual log records an alert points to."""
    auth = _query("""SELECT a.* FROM alert_evidence e
                     JOIN auth_logs a ON a.event_id = e.evidence_id
                     WHERE e.alert_id = ? ORDER BY a.timestamp""", (alert_id,))
    act = _query("""SELECT u.* FROM alert_evidence e
                    JOIN user_activity u ON u.activity_id = e.evidence_id
                    WHERE e.alert_id = ? ORDER BY u.timestamp""", (alert_id,))
    return {"auth_logs": auth, "user_activity": act}


# ---------- logs ---------------------------------------------------------
def get_auth_events(user_id=None, source_ip=None, start=None, end=None):
    """Login / MFA / logout events, oldest first."""
    sql, params = "SELECT * FROM auth_logs WHERE 1=1", []
    if user_id:
        sql += " AND user_id = ?"; params.append(user_id)
    if source_ip:
        sql += " AND source_ip = ?"; params.append(source_ip)
    if start:
        sql += " AND timestamp >= ?"; params.append(start)
    if end:
        sql += " AND timestamp <= ?"; params.append(end)
    return _query(sql + " ORDER BY timestamp", params)


def get_session_activity(session_id):
    """Everything done inside one login session."""
    return _query("SELECT * FROM user_activity WHERE session_id = ? ORDER BY timestamp",
                  (session_id,))


def get_user_resource_history(user_id, before):
    """Resources this user touched BEFORE a given time (their 'normal')."""
    rows = _query("SELECT DISTINCT resource FROM user_activity WHERE user_id = ? AND timestamp < ?",
                  (user_id, before))
    return {r["resource"] for r in rows}


# ---------- threat intel and history ------------------------------------
def lookup_indicator(value):
    """Reputation of an IP, domain or hash. None = not in our feed (unknown, NOT safe)."""
    rows = _query("SELECT * FROM threat_intelligence WHERE indicator_value = ?", (value,))
    return rows[0] if rows else None


def search_incidents(keyword):
    """Simple keyword search over past incidents (RAG with ChromaDB comes later)."""
    like = f"%{keyword}%"
    return _query("""SELECT incident_id, incident_type, severity, lessons_learned
                     FROM historical_incidents
                     WHERE incident_type LIKE ? OR description LIKE ? OR lessons_learned LIKE ?""",
                  (like, like, like))
