"""SQLite database setup, schema management, migrations, and backend user seeding."""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_addresses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    ip_address TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT 'Observed IP',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    is_trusted INTEGER NOT NULL DEFAULT 0,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    UNIQUE(user_id, ip_address),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS device_info (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    browser_name TEXT NOT NULL,
    os_name TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    device_fingerprint TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    is_trusted INTEGER NOT NULL DEFAULT 0,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    UNIQUE(user_id, device_name, device_fingerprint),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    device_name TEXT NOT NULL,
    os_name TEXT NOT NULL,
    browser_name TEXT NOT NULL,
    attempt_time TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('SUCCESS', 'FAILED')),
    failed_attempts_count INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    reasons TEXT NOT NULL DEFAULT 'Normal login activity',
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS failed_login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    first_failed_at TEXT NOT NULL,
    last_failed_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    UNIQUE(username, ip_address),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS account_lockouts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    failed_attempts_count INTEGER NOT NULL,
    locked_at TEXT NOT NULL,
    locked_until TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    unlocked_at TEXT,
    unlock_reason TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id INTEGER NOT NULL,
    user_id INTEGER,
    username TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('MEDIUM', 'HIGH')),
    risk_score INTEGER NOT NULL,
    title TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'INVESTIGATING', 'RESOLVED', 'DISMISSED')),
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    FOREIGN KEY (attempt_id) REFERENCES login_attempts(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS admin_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id INTEGER,
    lockout_id INTEGER,
    username TEXT NOT NULL,
    event_type TEXT NOT NULL,
    priority TEXT NOT NULL DEFAULT 'NORMAL' CHECK (priority IN ('NORMAL', 'HIGH')),
    recipient_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    delivery_status TEXT NOT NULL CHECK (delivery_status IN ('SENT', 'FAILED', 'SKIPPED')),
    error_message TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (attempt_id) REFERENCES login_attempts(id) ON DELETE SET NULL,
    FOREIGN KEY (lockout_id) REFERENCES account_lockouts(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_login_attempts_time ON login_attempts(attempt_time DESC);
CREATE INDEX IF NOT EXISTS idx_login_attempts_user_time ON login_attempts(username, attempt_time DESC);
CREATE INDEX IF NOT EXISTS idx_failed_attempts_active ON failed_login_attempts(username, is_active);
CREATE INDEX IF NOT EXISTS idx_lockouts_active ON account_lockouts(username, is_active, locked_until);
CREATE INDEX IF NOT EXISTS idx_security_alerts_status ON security_alerts(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_notifications_time ON admin_notifications(created_at DESC);
"""


def get_connection(db_path: str) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory and foreign keys enabled."""
    parent = os.path.dirname(db_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _apply_migrations(conn: sqlite3.Connection) -> None:
    """Ensure existing databases receive new columns without data loss."""
    cols = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(login_attempts)").fetchall()
    }
    if "failed_attempts_count" not in cols:
        conn.execute(
            "ALTER TABLE login_attempts ADD COLUMN failed_attempts_count INTEGER NOT NULL DEFAULT 0"
        )
        conn.commit()

    dev_sql_row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'device_info'"
    ).fetchone()
    dev_sql = (dev_sql_row["sql"] or "") if dev_sql_row else ""
    dev_cols = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(device_info)").fetchall()
    }
    if "device_fingerprint" not in dev_cols or "UNIQUE(user_id, device_name)" in dev_sql:
        fp_select = "device_fingerprint" if "device_fingerprint" in dev_cols else "''"
        conn.executescript(
            f"""
            PRAGMA foreign_keys = OFF;
            CREATE TABLE device_info_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                device_name TEXT NOT NULL,
                browser_name TEXT NOT NULL,
                os_name TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                device_fingerprint TEXT NOT NULL DEFAULT '',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                is_trusted INTEGER NOT NULL DEFAULT 0,
                attempt_count INTEGER NOT NULL DEFAULT 1,
                UNIQUE(user_id, device_name, device_fingerprint),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            INSERT INTO device_info_new (
                id, user_id, device_name, browser_name, os_name, user_agent,
                device_fingerprint, first_seen, last_seen, is_trusted, attempt_count
            )
            SELECT id, user_id, device_name, browser_name, os_name, user_agent,
                   {fp_select}, first_seen, last_seen, is_trusted, attempt_count
            FROM device_info;
            DROP TABLE device_info;
            ALTER TABLE device_info_new RENAME TO device_info;
            PRAGMA foreign_keys = ON;
            """
        )
        conn.commit()


def init_db(db_path: str, seed: bool = True) -> None:
    """Create database tables, apply migrations, and ensure backend accounts exist."""
    conn = get_connection(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        _apply_migrations(conn)
        conn.commit()
        if seed:
            seed_sample_data(conn)
    finally:
        conn.close()


def ensure_backend_accounts(conn: sqlite3.Connection) -> dict[str, int]:
    """Create required admin and backend user accounts idempotently with hashed passwords."""
    now = datetime.now().replace(microsecond=0)
    now_str = now.strftime("%Y-%m-%d %H:%M:%S")
    created_ts = (now - timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S")

    backend_accounts = [
        ("admin", "deepikaje24ad006@gmail.com", "Admin@1234", "admin", "127.0.0.1", "Local Admin Console"),
        ("deepu", "deepu@securemind.local", "123456", "user", None, None),
        ("gargi", "gargi@securemind.local", "@gargi", "user", None, None),
        ("hema", "hema@securemind.local", "2006", "user", None, None),
        ("divya", "divya@securemind.local", "divyashree", "user", None, None),
        ("alice", "alice@securemind.local", "Alice@1234", "user", "192.168.1.24", "Office Desktop"),
        ("bob", "bob@securemind.local", "Bob@1234", "user", "10.0.0.18", "Engineering VPN"),
        ("charlie", "charlie@securemind.local", "Charlie@1234", "user", "172.16.4.55", "Finance Subnet"),
    ]

    user_ids: dict[str, int] = {}
    for username, email, raw_password, role, baseline_ip, ip_label in backend_accounts:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (username,)
        ).fetchone()
        if existing:
            uid = int(existing["id"])
        else:
            cur = conn.execute(
                """
                INSERT INTO users (username, email, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (username, email, generate_password_hash(raw_password), role, created_ts),
            )
            uid = int(cur.lastrowid)

        user_ids[username] = uid

        if baseline_ip and ip_label:
            conn.execute(
                """
                INSERT OR IGNORE INTO ip_addresses (
                    user_id, ip_address, label, first_seen, last_seen, is_trusted, attempt_count
                ) VALUES (?, ?, ?, ?, ?, 1, 1)
                """,
                (uid, baseline_ip, ip_label, created_ts, now_str),
            )

    # Remove any legacy predefined baseline IP assignments for deepu, gargi, hema, divya
    conn.execute(
        """
        DELETE FROM ip_addresses
        WHERE label IN (
            'Deepu Localhost Baseline',
            'Gargi Test IP Baseline',
            'Hema Test IP Baseline',
            'Divya Test IP Baseline'
        )
        """
    )

    conn.commit()
    return user_ids


def seed_sample_data(conn: sqlite3.Connection) -> None:
    """Ensure backend accounts exist and populate sample login telemetry if empty."""
    had_attempts = conn.execute("SELECT COUNT(*) AS cnt FROM login_attempts").fetchone()["cnt"] > 0
    user_ids = ensure_backend_accounts(conn)
    if had_attempts:
        return

    now = datetime.now().replace(microsecond=0)
    created_ts = (now - timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S")

    # Additional baseline trusted IPs & devices for demo telemetry
    extra_ips = [
        (user_ids["admin"], "192.168.1.10", "SOC Workstation"),
        (user_ids["alice"], "127.0.0.1", "Local Test Client"),
    ]
    for uid, ip, label in extra_ips:
        conn.execute(
            """
            INSERT OR IGNORE INTO ip_addresses (user_id, ip_address, label, first_seen, last_seen, is_trusted, attempt_count)
            VALUES (?, ?, ?, ?, ?, 1, 5)
            """,
            (uid, ip, label, created_ts, (now - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S")),
        )

    chrome_win_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36"
    firefox_lin_ua = "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0"
    safari_mac_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15"

    trusted_devices = [
        (user_ids["admin"], "Chrome on Windows", "Chrome", "Windows", chrome_win_ua),
        (user_ids["alice"], "Chrome on Windows", "Chrome", "Windows", chrome_win_ua),
        (user_ids["bob"], "Firefox on Linux", "Firefox", "Linux", firefox_lin_ua),
        (user_ids["charlie"], "Safari on macOS", "Safari", "macOS", safari_mac_ua),
    ]
    from detection import parse_user_agent

    for uid, dname, bname, osname, ua in trusted_devices:
        fp = parse_user_agent(ua).device_fingerprint
        conn.execute(
            """
            INSERT OR IGNORE INTO device_info (user_id, device_name, browser_name, os_name, user_agent, device_fingerprint, first_seen, last_seen, is_trusted, attempt_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 5)
            """,
            (uid, dname, bname, osname, ua, fp, created_ts, (now - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S")),
        )

    conn.execute(
        """
        INSERT OR IGNORE INTO ip_addresses (user_id, ip_address, label, first_seen, last_seen, is_trusted, attempt_count)
        VALUES (?, ?, 'Unverified External IP', ?, ?, 0, 3)
        """,
        (user_ids["bob"], "185.220.101.42", (now - timedelta(hours=6)).strftime("%Y-%m-%d %H:%M:%S"), (now - timedelta(hours=6)).strftime("%Y-%m-%d %H:%M:%S")),
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO ip_addresses (user_id, ip_address, label, first_seen, last_seen, is_trusted, attempt_count)
        VALUES (?, ?, 'Unverified External IP', ?, ?, 0, 1)
        """,
        (user_ids["alice"], "203.0.113.77", (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S"), (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")),
    )
    edge_android_ua = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/125.0.0.0 Mobile Safari/537.36 Edg/125.0"
    curl_ua = "curl/8.7.1"
    conn.execute(
        """
        INSERT OR IGNORE INTO device_info (user_id, device_name, browser_name, os_name, user_agent, first_seen, last_seen, is_trusted, attempt_count)
        VALUES (?, 'Edge on Android', 'Edge', 'Android', ?, ?, ?, 0, 1)
        """,
        (user_ids["alice"], edge_android_ua, (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S"), (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")),
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO device_info (user_id, device_name, browser_name, os_name, user_agent, first_seen, last_seen, is_trusted, attempt_count)
        VALUES (?, 'curl on Unknown OS', 'curl', 'Unknown OS', ?, ?, ?, 0, 3)
        """,
        (user_ids["bob"], curl_ua, (now - timedelta(hours=6)).strftime("%Y-%m-%d %H:%M:%S"), (now - timedelta(hours=6)).strftime("%Y-%m-%d %H:%M:%S")),
    )

    def ts(hours_ago: float) -> str:
        return (now - timedelta(hours=hours_ago)).strftime("%Y-%m-%d %H:%M:%S")

    sample_attempts = [
        (user_ids["admin"], "admin", "192.168.1.10", chrome_win_ua, "Chrome on Windows", "Windows", "Chrome", ts(22), "SUCCESS", 0, 0, "LOW", 0, "Normal login activity", None),
        (user_ids["alice"], "alice", "192.168.1.24", chrome_win_ua, "Chrome on Windows", "Windows", "Chrome", ts(18), "SUCCESS", 0, 0, "LOW", 0, "Normal login activity", None),
        (user_ids["charlie"], "charlie", "172.16.4.55", safari_mac_ua, "Safari on macOS", "macOS", "Safari", ts(14), "FAILED", 1, 15, "LOW", 0, "Incorrect username or password", None),
        (user_ids["charlie"], "charlie", "172.16.4.55", safari_mac_ua, "Safari on macOS", "macOS", "Safari", ts(13.9), "SUCCESS", 0, 0, "LOW", 0, "Normal login activity", None),
        (user_ids["bob"], "bob", "185.220.101.42", curl_ua, "curl on Unknown OS", "Unknown OS", "curl", ts(6.2), "FAILED", 1, 95, "HIGH", 1, "Incorrect username or password; Unfamiliar IP address (185.220.101.42); Unknown device (curl on Unknown OS); Multiple simultaneous suspicious signals detected", "Multi-Factor Suspicious Login Detected"),
        (user_ids["bob"], "bob", "185.220.101.42", curl_ua, "curl on Unknown OS", "Unknown OS", "curl", ts(6.15), "FAILED", 2, 100, "HIGH", 1, "Multiple incorrect password attempts (2nd recent failure); Unfamiliar IP address (185.220.101.42); Unknown device (curl on Unknown OS); Multiple simultaneous suspicious signals detected", "Multi-Factor Suspicious Login Detected"),
        (user_ids["bob"], "bob", "185.220.101.42", curl_ua, "curl on Unknown OS", "Unknown OS", "curl", ts(6.1), "FAILED", 3, 100, "HIGH", 1, "Repeated failed login attempts (3 failures within 15 min); Unfamiliar IP address (185.220.101.42); Unknown device (curl on Unknown OS); Multiple simultaneous suspicious signals detected", "Brute-Force / Repeated Failed Logins"),
        (user_ids["bob"], "bob", "10.0.0.18", firefox_lin_ua, "Firefox on Linux", "Linux", "Firefox", ts(4), "SUCCESS", 0, 0, "LOW", 0, "Normal login activity", None),
        (user_ids["alice"], "alice", "203.0.113.77", edge_android_ua, "Edge on Android", "Android", "Edge", ts(2), "SUCCESS", 0, 80, "HIGH", 1, "Unfamiliar IP address (203.0.113.77); Unknown device (Edge on Android); Multiple simultaneous suspicious signals detected", "Multi-Factor Suspicious Login Detected"),
        (user_ids["charlie"], "charlie", "172.16.4.55", safari_mac_ua, "Safari on macOS", "macOS", "Safari", (now - timedelta(days=1)).replace(hour=2, minute=35, second=12).strftime("%Y-%m-%d %H:%M:%S"), "SUCCESS", 0, 30, "MEDIUM", 1, "Unusual login hour (02:35, outside normal 06:00-23:59)", "Off-Hours Login Activity"),
        (user_ids["admin"], "admin", "127.0.0.1", chrome_win_ua, "Chrome on Windows", "Windows", "Chrome", ts(0.5), "SUCCESS", 0, 0, "LOW", 0, "Normal login activity", None),
    ]

    for row in sample_attempts:
        (
            uid, uname, ip, ua, dname, osname, bname,
            atime, status, fcnt, rscore, rlevel, is_susp, reasons, alert_title
        ) = row
        cur = conn.execute(
            """
            INSERT INTO login_attempts (
                user_id, username, ip_address, user_agent, device_name,
                os_name, browser_name, attempt_time, status, failed_attempts_count,
                risk_score, risk_level, is_suspicious, reasons
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (uid, uname, ip, ua, dname, osname, bname, atime, status, fcnt, rscore, rlevel, is_susp, reasons),
        )
        attempt_id = int(cur.lastrowid)
        if is_susp and alert_title:
            alert_status = "RESOLVED" if "02:35" in reasons else "OPEN"
            resolved_at = ts(1) if alert_status == "RESOLVED" else None
            conn.execute(
                """
                INSERT INTO security_alerts (
                    attempt_id, user_id, username, severity, risk_score,
                    title, reason, status, created_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (attempt_id, uid, uname, rlevel, rscore, alert_title, reasons, alert_status, atime, resolved_at),
            )

    conn.commit()


if __name__ == "__main__":
    from config import Config

    init_db(Config.DATABASE_PATH, seed=True)
    print(f"Database initialized at: {Config.DATABASE_PATH}")
