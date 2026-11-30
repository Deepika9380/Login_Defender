"""Flask web application for Login Defender — Suspicious Login Activity Detection System."""

from __future__ import annotations

import ipaddress
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config
from database import get_connection, init_db
from detection import DeviceProfile, evaluate_login_attempt, parse_user_agent
from notifications import send_admin_notification

LOCKED_ACCOUNT_MESSAGE = (
    "ACCOUNT TEMPORARILY LOCKED: Too many failed login attempts. "
    "Please try again after 15 minutes."
)


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    init_db(app.config["DATABASE_PATH"], seed=app.config.get("SEED_SAMPLE_DATA", True))

    def get_db() -> sqlite3.Connection:
        if "db" not in g:
            g.db = get_connection(app.config["DATABASE_PATH"])
        return g.db

    @app.teardown_appcontext
    def close_db(_exception: BaseException | None) -> None:
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def allow_context_override() -> bool:
        if app.config.get("IS_PRODUCTION"):
            return False
        return bool(app.config.get("ALLOW_CONTEXT_OVERRIDE") or app.testing or app.debug)

    # ------------------------------------------------------------------
    # CSRF & Session Helpers
    # ------------------------------------------------------------------
    def get_csrf_token() -> str:
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token

    def validate_csrf() -> bool:
        expected = session.get("_csrf_token")
        provided = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        return bool(expected and provided and secrets.compare_digest(expected, provided))

    @app.context_processor
    def inject_globals() -> dict:
        return {
            "csrf_token": get_csrf_token,
            "current_user": {
                "id": session.get("user_id"),
                "username": session.get("username"),
                "role": session.get("role"),
            }
            if session.get("user_id")
            else None,
        }

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                flash("Please sign in to access this page.", "warning")
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    def admin_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Authentication required"}), 401
                flash("Please sign in as an administrator to view the security dashboard.", "warning")
                return redirect(url_for("login"))
            if session.get("role") != "admin":
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Administrator authorization required"}), 403
                flash("Administrator privileges are required to access the Login Defender Admin Dashboard.", "error")
                return redirect(url_for("portal"))
            return view(*args, **kwargs)

        return wrapped

    # ------------------------------------------------------------------
    # Lockout, Failed Attempt Tracking, IP/Device & Login Pipeline
    # ------------------------------------------------------------------
    def extract_client_ip() -> str:
        """Return server-observed client IP address."""
        return request.remote_addr or "127.0.0.1"

    def reset_failed_attempts(conn: sqlite3.Connection, username: str) -> None:
        """Reset active failed attempt counters for a username."""
        conn.execute(
            """
            UPDATE failed_login_attempts
            SET is_active = 0, attempt_count = 0
            WHERE LOWER(username) = LOWER(?) AND is_active = 1
            """,
            (username,),
        )

    def expire_stale_lockouts(conn: sqlite3.Connection, now_dt: datetime) -> None:
        """Expire lockouts whose 15-minute duration has elapsed and reset counters."""
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        expired_rows = conn.execute(
            """
            SELECT id, username
            FROM account_lockouts
            WHERE is_active = 1 AND locked_until <= ?
            """,
            (now_str,),
        ).fetchall()
        for row in expired_rows:
            conn.execute(
                """
                UPDATE account_lockouts
                SET is_active = 0, unlocked_at = ?, unlock_reason = 'EXPIRED'
                WHERE id = ?
                """,
                (now_str, row["id"]),
            )
            reset_failed_attempts(conn, row["username"])

        # Guardrail: reset any stale active failure streak >= MAX_FAILED_ATTEMPTS with no active lockout
        stale_streaks = conn.execute(
            """
            SELECT DISTINCT f.username
            FROM failed_login_attempts f
            WHERE f.is_active = 1
              AND f.attempt_count >= ?
              AND NOT EXISTS (
                  SELECT 1 FROM account_lockouts al
                  WHERE al.is_active = 1
                    AND al.locked_until > ?
                    AND LOWER(al.username) = LOWER(f.username)
              )
            """,
            (int(app.config["MAX_FAILED_ATTEMPTS"]), now_str),
        ).fetchall()
        for s_row in stale_streaks:
            reset_failed_attempts(conn, s_row["username"])

        if expired_rows or stale_streaks:
            conn.commit()

    def get_active_lockout(
        conn: sqlite3.Connection,
        *,
        username: str | None,
        ip_address: str,
        attempt_dt: datetime,
    ) -> sqlite3.Row | None:
        """Check whether the account (or unknown username+IP pair) is currently locked."""
        expire_stale_lockouts(conn, attempt_dt)
        if not username:
            return None
        attempt_str = attempt_dt.strftime("%Y-%m-%d %H:%M:%S")
        return conn.execute(
            """
            SELECT *
            FROM account_lockouts
            WHERE is_active = 1
              AND locked_until > ?
              AND (LOWER(username) = LOWER(?) OR (user_id IS NULL AND ip_address = ?))
            ORDER BY id DESC
            LIMIT 1
            """,
            (attempt_str, username, ip_address),
        ).fetchone()

    def build_lockout_state(locked_until_str: str | None, now_dt: datetime) -> dict | None:
        """Build backend-synced lockout payload for countdown rendering."""
        if not locked_until_str:
            return None
        locked_until_dt = datetime.strptime(locked_until_str, "%Y-%m-%d %H:%M:%S")
        remaining = max(0, int((locked_until_dt - now_dt).total_seconds()))
        if remaining <= 0:
            return None
        return {
            "locked": True,
            "locked_until": locked_until_dt.strftime("%Y-%m-%dT%H:%M:%S"),
            "locked_until_display": locked_until_str,
            "server_now": now_dt.strftime("%Y-%m-%dT%H:%M:%S"),
            "remaining_seconds": remaining,
        }

    def increment_failed_attempts(
        conn: sqlite3.Connection,
        *,
        user_id: int | None,
        username: str,
        ip_address: str,
        attempt_str: str,
    ) -> int:
        """Track failed attempts per account and IP address; return consecutive failures (1..MAX)."""
        canonical_key = username.lower()
        max_attempts = int(app.config["MAX_FAILED_ATTEMPTS"])

        # Start a clean cycle if a previous completed cycle (>= max_attempts) is still active
        current_total_row = conn.execute(
            """
            SELECT COALESCE(SUM(attempt_count), 0) AS total_cnt
            FROM failed_login_attempts
            WHERE LOWER(username) = ? AND is_active = 1
            """,
            (canonical_key,),
        ).fetchone()
        if current_total_row and int(current_total_row["total_cnt"]) >= max_attempts:
            reset_failed_attempts(conn, username)

        existing = conn.execute(
            """
            SELECT id, attempt_count, is_active
            FROM failed_login_attempts
            WHERE LOWER(username) = ? AND ip_address = ?
            """,
            (canonical_key, ip_address),
        ).fetchone()

        if existing is None:
            conn.execute(
                """
                INSERT INTO failed_login_attempts (
                    user_id, username, ip_address, attempt_count,
                    first_failed_at, last_failed_at, is_active
                ) VALUES (?, ?, ?, 1, ?, ?, 1)
                """,
                (user_id, username, ip_address, attempt_str, attempt_str),
            )
        elif existing["is_active"] == 1:
            conn.execute(
                """
                UPDATE failed_login_attempts
                SET attempt_count = attempt_count + 1,
                    last_failed_at = ?,
                    user_id = COALESCE(user_id, ?)
                WHERE id = ?
                """,
                (attempt_str, user_id, existing["id"]),
            )
        else:
            conn.execute(
                """
                UPDATE failed_login_attempts
                SET attempt_count = 1,
                    first_failed_at = ?,
                    last_failed_at = ?,
                    is_active = 1,
                    user_id = COALESCE(user_id, ?)
                WHERE id = ?
                """,
                (attempt_str, attempt_str, user_id, existing["id"]),
            )

        total_row = conn.execute(
            """
            SELECT COALESCE(SUM(attempt_count), 0) AS total_cnt
            FROM failed_login_attempts
            WHERE LOWER(username) = ? AND is_active = 1
            """,
            (canonical_key,),
        ).fetchone()
        return min(max_attempts, int(total_row["total_cnt"]) if total_row else 1)

    def record_ip_and_device(
        conn: sqlite3.Connection,
        *,
        user_id: int,
        ip_address: str,
        device_profile: DeviceProfile,
        attempt_str: str,
        is_first_ip: bool,
        is_first_dev: bool,
    ) -> None:
        """Record or update observed IP address and device fingerprint for a user."""
        ip_row = conn.execute(
            "SELECT id, is_trusted FROM ip_addresses WHERE user_id = ? AND ip_address = ?",
            (user_id, ip_address),
        ).fetchone()
        if ip_row is None:
            trusted_flag = 1 if is_first_ip else 0
            label = "Primary Trusted IP" if trusted_flag else "Observed IP"
            conn.execute(
                """
                INSERT INTO ip_addresses (user_id, ip_address, label, first_seen, last_seen, is_trusted, attempt_count)
                VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (user_id, ip_address, label, attempt_str, attempt_str, trusted_flag),
            )
        else:
            conn.execute(
                """
                UPDATE ip_addresses
                SET last_seen = ?, attempt_count = attempt_count + 1
                WHERE id = ?
                """,
                (attempt_str, ip_row["id"]),
            )

        dev_row = conn.execute(
            """
            SELECT id, is_trusted, device_fingerprint
            FROM device_info
            WHERE user_id = ? AND device_name = ? AND device_fingerprint = ?
            """,
            (user_id, device_profile.device_name, device_profile.device_fingerprint),
        ).fetchone()
        if dev_row is None:
            # Upgrade legacy device row if fingerprint was empty
            legacy_row = conn.execute(
                """
                SELECT id FROM device_info
                WHERE user_id = ? AND device_name = ? AND device_fingerprint = ''
                """,
                (user_id, device_profile.device_name),
            ).fetchone()
            if legacy_row is not None:
                conn.execute(
                    """
                    UPDATE device_info
                    SET last_seen = ?, user_agent = ?, device_fingerprint = ?, attempt_count = attempt_count + 1
                    WHERE id = ?
                    """,
                    (
                        attempt_str,
                        device_profile.user_agent,
                        device_profile.device_fingerprint,
                        legacy_row["id"],
                    ),
                )
            else:
                trusted_flag = 1 if is_first_dev else 0
                conn.execute(
                    """
                    INSERT INTO device_info (
                        user_id, device_name, browser_name, os_name, user_agent,
                        device_fingerprint, first_seen, last_seen, is_trusted, attempt_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        user_id,
                        device_profile.device_name,
                        device_profile.browser_name,
                        device_profile.os_name,
                        device_profile.user_agent,
                        device_profile.device_fingerprint,
                        attempt_str,
                        attempt_str,
                        trusted_flag,
                    ),
                )
        else:
            conn.execute(
                """
                UPDATE device_info
                SET last_seen = ?, user_agent = ?, attempt_count = attempt_count + 1
                WHERE id = ?
                """,
                (attempt_str, device_profile.user_agent, dev_row["id"]),
            )

    def process_login_attempt(
        conn: sqlite3.Connection,
        *,
        username: str,
        password: str,
        ip_address: str,
        user_agent: str,
        attempt_dt: datetime,
        request_headers=None,
    ) -> dict:
        """Enforce lockout policy, verify credentials, run detection, persist logs & notify admin."""
        user = conn.execute(
            "SELECT id, username, email, password_hash, role, is_active FROM users WHERE LOWER(username) = LOWER(?)",
            (username,),
        ).fetchone()

        user_id = int(user["id"]) if user else None
        canonical_username = user["username"] if user else username
        device_profile = parse_user_agent(user_agent, headers=request_headers)
        attempt_str = attempt_dt.strftime("%Y-%m-%d %H:%M:%S")
        lock_now_dt = datetime.now().replace(microsecond=0)

        # 1. Enforce active 15-minute lockout BEFORE evaluating credentials
        active_lock = get_active_lockout(
            conn,
            username=canonical_username,
            ip_address=ip_address,
            attempt_dt=lock_now_dt,
        )
        if active_lock is not None:
            locked_cnt = int(active_lock["failed_attempts_count"])
            lockout_id = int(active_lock["id"])
            locked_until_str = active_lock["locked_until"]
            reason_msg = (
                f"Login denied: Account temporarily locked until {locked_until_str} "
                f"after {locked_cnt} consecutive failed attempts"
            )
            cur = conn.execute(
                """
                INSERT INTO login_attempts (
                    user_id, username, ip_address, user_agent, device_name,
                    os_name, browser_name, attempt_time, status, failed_attempts_count,
                    risk_score, risk_level, is_suspicious, reasons
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'FAILED', ?, 100, 'HIGH', 1, ?)
                """,
                (
                    user_id,
                    canonical_username,
                    ip_address,
                    device_profile.user_agent,
                    device_profile.device_name,
                    device_profile.os_name,
                    device_profile.browser_name,
                    attempt_str,
                    locked_cnt,
                    reason_msg,
                ),
            )
            attempt_id = int(cur.lastrowid)
            conn.execute(
                """
                INSERT INTO security_alerts (
                    attempt_id, user_id, username, severity, risk_score,
                    title, reason, status, created_at
                ) VALUES (?, ?, ?, 'HIGH', 100, 'Blocked Login During Account Lockout', ?, 'OPEN', ?)
                """,
                (attempt_id, user_id, canonical_username, reason_msg, attempt_str),
            )
            conn.commit()

            notif = send_admin_notification(
                conn,
                app.config,
                attempt_id=attempt_id,
                lockout_id=lockout_id,
                username=canonical_username,
                login_status="FAILED",
                ip_address=ip_address,
                device_name=device_profile.device_name,
                browser_name=device_profile.browser_name,
                os_name=device_profile.os_name,
                attempt_time=attempt_str,
                failed_attempts_count=locked_cnt,
                risk_score=100,
                risk_level="HIGH",
                is_suspicious=True,
                reason=reason_msg,
                account_locked=True,
                locked_attempt_blocked=True,
                locked_until=locked_until_str,
            )
            return {
                "user": None,
                "canonical_username": canonical_username,
                "password_valid": False,
                "account_locked": True,
                "locked_until": locked_until_str,
                "lockout_state": build_lockout_state(locked_until_str, lock_now_dt),
                "lockout_id": lockout_id,
                "attempt_id": attempt_id,
                "alert_id": None,
                "status": "FAILED",
                "ip_address": ip_address,
                "device_name": device_profile.device_name,
                "browser_name": device_profile.browser_name,
                "attempt_time": attempt_str,
                "failed_attempts_count": locked_cnt,
                "risk_score": 100,
                "risk_level": "HIGH",
                "is_suspicious": True,
                "reasons": LOCKED_ACCOUNT_MESSAGE,
                "triggered_rules": ["ACCOUNT_LOCKED"],
                "notification": notif,
            }

        # 2. Authenticate password & update consecutive failure counter
        password_valid = bool(
            user and user["is_active"] == 1 and check_password_hash(user["password_hash"], password)
        )
        status = "SUCCESS" if password_valid else "FAILED"

        if password_valid:
            prior_row = conn.execute(
                """
                SELECT COALESCE(SUM(attempt_count), 0) AS cnt
                FROM failed_login_attempts
                WHERE LOWER(username) = LOWER(?) AND is_active = 1
                """,
                (canonical_username,),
            ).fetchone()
            consecutive_for_eval = int(prior_row["cnt"]) if prior_row else 0
            reset_failed_attempts(conn, canonical_username)
            failed_attempts_count = 0
        else:
            failed_attempts_count = increment_failed_attempts(
                conn,
                user_id=user_id,
                username=canonical_username,
                ip_address=ip_address,
                attempt_str=attempt_str,
            )
            consecutive_for_eval = failed_attempts_count

        detection = evaluate_login_attempt(
            conn,
            user_id=user_id,
            username=canonical_username,
            ip_address=ip_address,
            device_profile=device_profile,
            password_valid=password_valid,
            attempt_dt=attempt_dt,
            consecutive_failures=consecutive_for_eval,
        )

        account_locked = False
        lockout_id = None
        locked_until_str = None
        reasons_list = list(detection.reasons)
        risk_score = detection.risk_score
        risk_level = detection.risk_level
        is_suspicious = detection.is_suspicious
        alert_title = detection.alert_title

        if not password_valid and failed_attempts_count >= int(app.config["MAX_FAILED_ATTEMPTS"]):
            account_locked = True
            risk_score = 100
            risk_level = "HIGH"
            is_suspicious = True
            alert_title = "Account Temporarily Locked (5 Failed Attempts)"
            locked_at_str = lock_now_dt.strftime("%Y-%m-%d %H:%M:%S")
            locked_until_dt = lock_now_dt + timedelta(
                minutes=int(app.config["LOCKOUT_DURATION_MINUTES"])
            )
            locked_until_str = locked_until_dt.strftime("%Y-%m-%d %H:%M:%S")
            reasons_list.append(
                f"Maximum failed attempts reached ({failed_attempts_count}/5); account locked until {locked_until_str}"
            )

        reason_text = "; ".join(reasons_list) if reasons_list else "Normal login activity"

        cur = conn.execute(
            """
            INSERT INTO login_attempts (
                user_id, username, ip_address, user_agent, device_name,
                os_name, browser_name, attempt_time, status, failed_attempts_count,
                risk_score, risk_level, is_suspicious, reasons
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                canonical_username,
                ip_address,
                device_profile.user_agent,
                device_profile.device_name,
                device_profile.os_name,
                device_profile.browser_name,
                attempt_str,
                status,
                failed_attempts_count,
                risk_score,
                risk_level,
                1 if is_suspicious else 0,
                reason_text,
            ),
        )
        attempt_id = int(cur.lastrowid)

        if account_locked and locked_until_str:
            lock_cur = conn.execute(
                """
                INSERT INTO account_lockouts (
                    user_id, username, ip_address, failed_attempts_count,
                    locked_at, locked_until, is_active
                ) VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    user_id,
                    canonical_username,
                    ip_address,
                    failed_attempts_count,
                    locked_at_str,
                    locked_until_str,
                ),
            )
            lockout_id = int(lock_cur.lastrowid)

        if user_id is not None:
            trusted_ip_cnt = conn.execute(
                "SELECT COUNT(*) AS cnt FROM ip_addresses WHERE user_id = ? AND is_trusted = 1",
                (user_id,),
            ).fetchone()["cnt"]
            trusted_dev_cnt = conn.execute(
                "SELECT COUNT(*) AS cnt FROM device_info WHERE user_id = ? AND is_trusted = 1",
                (user_id,),
            ).fetchone()["cnt"]
            is_first_ip = password_valid and not is_suspicious and trusted_ip_cnt == 0
            is_first_dev = password_valid and not is_suspicious and trusted_dev_cnt == 0
            record_ip_and_device(
                conn,
                user_id=user_id,
                ip_address=ip_address,
                device_profile=device_profile,
                attempt_str=attempt_str,
                is_first_ip=is_first_ip,
                is_first_dev=is_first_dev,
            )

        alert_id = None
        if is_suspicious:
            severity = "HIGH" if risk_level == "HIGH" else "MEDIUM"
            alert_cur = conn.execute(
                """
                INSERT INTO security_alerts (
                    attempt_id, user_id, username, severity, risk_score,
                    title, reason, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
                """,
                (
                    attempt_id,
                    user_id,
                    canonical_username,
                    severity,
                    risk_score,
                    alert_title,
                    reason_text,
                    attempt_str,
                ),
            )
            alert_id = int(alert_cur.lastrowid)

        conn.commit()

        notif = send_admin_notification(
            conn,
            app.config,
            attempt_id=attempt_id,
            lockout_id=lockout_id,
            username=canonical_username,
            login_status=status,
            ip_address=ip_address,
            device_name=device_profile.device_name,
            browser_name=device_profile.browser_name,
            os_name=device_profile.os_name,
            attempt_time=attempt_str,
            failed_attempts_count=failed_attempts_count,
            risk_score=risk_score,
            risk_level=risk_level,
            is_suspicious=is_suspicious,
            reason=reason_text,
            triggered_rules=detection.triggered_rules,
            account_locked=account_locked,
            locked_attempt_blocked=False,
            locked_until=locked_until_str,
        )

        return {
            "user": dict(user) if user else None,
            "canonical_username": canonical_username,
            "password_valid": password_valid,
            "account_locked": account_locked,
            "locked_until": locked_until_str,
            "lockout_state": build_lockout_state(locked_until_str, lock_now_dt)
            if account_locked
            else None,
            "lockout_id": lockout_id,
            "attempt_id": attempt_id,
            "alert_id": alert_id,
            "status": status,
            "ip_address": ip_address,
            "device_name": device_profile.device_name,
            "browser_name": device_profile.browser_name,
            "attempt_time": attempt_str,
            "failed_attempts_count": failed_attempts_count,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "is_suspicious": is_suspicious,
            "reasons": reason_text,
            "triggered_rules": detection.triggered_rules,
            "notification": notif,
        }

    # ------------------------------------------------------------------
    # Page Routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        if session.get("user_id"):
            if session.get("role") == "admin":
                return redirect(url_for("dashboard"))
            return redirect(url_for("portal"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        override_allowed = allow_context_override()

        if request.method == "GET":
            conn = get_db()
            now_dt = datetime.now().replace(microsecond=0)
            locked_user = session.get("locked_username")
            locked_ip = session.get("locked_ip") or extract_client_ip()
            active_lock = get_active_lockout(
                conn,
                username=locked_user,
                ip_address=locked_ip,
                attempt_dt=now_dt,
            )
            lockout_state = None
            if active_lock is not None:
                lockout_state = build_lockout_state(active_lock["locked_until"], now_dt)
            else:
                session.pop("locked_username", None)
                session.pop("locked_ip", None)

            return render_template(
                "login.html",
                detected_ip=extract_client_ip(),
                allow_context_override=override_allowed,
                lockout_state=lockout_state,
            )

        if not validate_csrf():
            flash("Invalid or expired security token. Please try signing in again.", "error")
            return (
                render_template(
                    "login.html",
                    detected_ip=extract_client_ip(),
                    allow_context_override=override_allowed,
                ),
                400,
            )

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        override_ip = request.form.get("override_ip", "").strip() if override_allowed else ""
        override_ua = request.form.get("override_ua", "").strip() if override_allowed else ""
        override_hour = request.form.get("override_hour", "").strip() if override_allowed else ""

        if not username or not password:
            flash("Both username and password are required.", "error")
            return (
                render_template(
                    "login.html",
                    detected_ip=extract_client_ip(),
                    allow_context_override=override_allowed,
                    form_username=username,
                    error_field="username" if not username else "password",
                ),
                400,
            )

        client_ip = extract_client_ip()
        if override_ip:
            try:
                ipaddress.ip_address(override_ip)
                client_ip = override_ip
            except ValueError:
                flash("Simulated IP address format is invalid (expected IPv4 or IPv6).", "error")
                return (
                    render_template(
                        "login.html",
                        detected_ip=extract_client_ip(),
                        allow_context_override=override_allowed,
                        form_username=username,
                    ),
                    400,
                )

        user_agent = override_ua or request.headers.get("User-Agent", "Unknown")
        attempt_dt = datetime.now().replace(microsecond=0)
        if override_hour != "":
            try:
                hour_val = int(override_hour)
                if not 0 <= hour_val <= 23:
                    raise ValueError
                attempt_dt = attempt_dt.replace(hour=hour_val, minute=15, second=0)
            except ValueError:
                flash("Simulated hour must be a whole number between 0 and 23.", "error")
                return (
                    render_template(
                        "login.html",
                        detected_ip=extract_client_ip(),
                        allow_context_override=override_allowed,
                        form_username=username,
                    ),
                    400,
                )

        conn = get_db()
        result = process_login_attempt(
            conn,
            username=username,
            password=password,
            ip_address=client_ip,
            user_agent=user_agent,
            attempt_dt=attempt_dt,
            request_headers=None if override_ua else request.headers,
        )

        if result["account_locked"]:
            session["locked_username"] = result["canonical_username"]
            session["locked_ip"] = client_ip
            flash(LOCKED_ACCOUNT_MESSAGE, "error")
            return (
                render_template(
                    "login.html",
                    detected_ip=extract_client_ip(),
                    allow_context_override=override_allowed,
                    form_username="",
                    lockout_state=result["lockout_state"],
                    last_result=result,
                    error_field="username",
                ),
                423,
            )

        if result["password_valid"]:
            user = result["user"]
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            get_csrf_token()

            if result["is_suspicious"]:
                flash(
                    f"Signed in, but suspicious activity was flagged (Risk {result['risk_score']}/100 - {result['risk_level']}): {result['reasons']}",
                    "warning",
                )
            else:
                flash(
                    f"Welcome back, {user['username']}. Login verified with Low Risk ({result['risk_score']}/100).",
                    "success",
                )

            if user["role"] == "admin":
                return redirect(url_for("dashboard"))
            return redirect(url_for("portal"))

        # Generic error message that displays unified attempt count without revealing username existence
        flash(
            f"Invalid username or password. Failed attempt {result['failed_attempts_count']}/5.",
            "error",
        )
        return (
            render_template(
                "login.html",
                detected_ip=extract_client_ip(),
                allow_context_override=override_allowed,
                form_username=username,
                last_result=result,
                error_field="password",
            ),
            401,
        )

    @app.route("/api/lockout-status")
    def api_lockout_status():
        """Return current backend lockout status and expire stale lockouts automatically."""
        conn = get_db()
        now_dt = datetime.now().replace(microsecond=0)
        locked_user = session.get("locked_username")
        locked_ip = session.get("locked_ip") or extract_client_ip()
        active_lock = get_active_lockout(
            conn,
            username=locked_user,
            ip_address=locked_ip,
            attempt_dt=now_dt,
        )
        state = build_lockout_state(active_lock["locked_until"], now_dt) if active_lock else None
        if state is None:
            session.pop("locked_username", None)
            session.pop("locked_ip", None)
            return jsonify({"locked": False, "remaining_seconds": 0})
        return jsonify(state)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "GET":
            return render_template("register.html")

        if not validate_csrf():
            flash("Invalid or expired security token. Please try again.", "error")
            return render_template("register.html"), 400

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3 or len(username) > 32:
            flash("Username must be between 3 and 32 characters.", "error")
            return render_template("register.html", form_username=username, form_email=email), 400

        if "@" not in email or "." not in email:
            flash("Please provide a valid email address.", "error")
            return render_template("register.html", form_username=username, form_email=email), 400

        if len(password) < 8:
            flash("Password must be at least 8 characters long.", "error")
            return render_template("register.html", form_username=username, form_email=email), 400

        conn = get_db()
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (username,)
        ).fetchone()
        if existing:
            flash("That username is already registered. Please choose another.", "error")
            return render_template("register.html", form_username=username, form_email=email), 409

        now_str = datetime.now().replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, role, is_active, created_at)
            VALUES (?, ?, ?, 'user', 1, ?)
            """,
            (username, email, generate_password_hash(password), now_str),
        )
        new_user_id = int(cur.lastrowid)

        client_ip = extract_client_ip()
        device_profile = parse_user_agent(request.headers.get("User-Agent", "Unknown"))
        record_ip_and_device(
            conn,
            user_id=new_user_id,
            ip_address=client_ip,
            device_profile=device_profile,
            attempt_str=now_str,
            is_first_ip=True,
            is_first_dev=True,
        )
        conn.commit()

        flash("Account created successfully! Your current IP and device were registered as trusted baseline.", "success")
        return redirect(url_for("login"))

    @app.route("/logout", methods=["POST"])
    def logout():
        if not validate_csrf():
            abort(400)
        session.clear()
        flash("You have been signed out securely.", "info")
        return redirect(url_for("login"))

    @app.route("/portal")
    @login_required
    def portal():
        conn = get_db()
        uid = session["user_id"]
        recent_attempts = conn.execute(
            """
            SELECT * FROM login_attempts
            WHERE user_id = ?
            ORDER BY attempt_time DESC, id DESC
            LIMIT 20
            """,
            (uid,),
        ).fetchall()

        successful_logins = conn.execute(
            """
            SELECT * FROM login_attempts
            WHERE user_id = ? AND status = 'SUCCESS'
            ORDER BY attempt_time DESC, id DESC
            LIMIT 2
            """,
            (uid,),
        ).fetchall()
        # Previous successful login (prior to current session if available, else latest)
        previous_success = (
            successful_logins[1]
            if len(successful_logins) > 1
            else (successful_logins[0] if successful_logins else None)
        )

        failed_history = conn.execute(
            """
            SELECT * FROM login_attempts
            WHERE user_id = ? AND status = 'FAILED'
            ORDER BY attempt_time DESC, id DESC
            LIMIT 15
            """,
            (uid,),
        ).fetchall()

        suspicious_warnings = conn.execute(
            """
            SELECT * FROM login_attempts
            WHERE user_id = ? AND is_suspicious = 1
            ORDER BY attempt_time DESC, id DESC
            LIMIT 10
            """,
            (uid,),
        ).fetchall()

        known_ips = conn.execute(
            "SELECT * FROM ip_addresses WHERE user_id = ? ORDER BY last_seen DESC",
            (uid,),
        ).fetchall()
        known_devices = conn.execute(
            "SELECT * FROM device_info WHERE user_id = ? ORDER BY last_seen DESC",
            (uid,),
        ).fetchall()
        my_alerts = conn.execute(
            """
            SELECT * FROM security_alerts
            WHERE user_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT 10
            """,
            (uid,),
        ).fetchall()

        open_alert_cnt = sum(1 for a in my_alerts if a["status"] in ("OPEN", "INVESTIGATING"))
        security_status = "WARNING" if (open_alert_cnt > 0 or len(suspicious_warnings) > 0) else "SECURE"

        return render_template(
            "portal.html",
            recent_attempts=recent_attempts,
            previous_success=previous_success,
            failed_history=failed_history,
            suspicious_warnings=suspicious_warnings,
            known_ips=known_ips,
            known_devices=known_devices,
            my_alerts=my_alerts,
            security_status=security_status,
            open_alert_cnt=open_alert_cnt,
        )

    @app.route("/dashboard")
    @admin_required
    def dashboard():
        return render_template("dashboard.html")

    # ------------------------------------------------------------------
    # JSON APIs for Live Dashboard & Account Management
    # ------------------------------------------------------------------
    @app.route("/api/dashboard")
    @admin_required
    def api_dashboard():
        conn = get_db()
        now_dt = datetime.now().replace(microsecond=0)
        expire_stale_lockouts(conn, now_dt)

        status_filter = request.args.get("status", "ALL").upper()
        risk_filter = request.args.get("risk_level", "ALL").upper()
        search_q = request.args.get("search", "").strip()
        try:
            limit = max(5, min(100, int(request.args.get("limit", "35"))))
        except ValueError:
            limit = 35

        kpi_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_logins,
                COALESCE(SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END), 0) AS successful_logins,
                COALESCE(SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END), 0) AS failed_logins,
                COALESCE(SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END), 0) AS suspicious_logins,
                COALESCE(ROUND(AVG(risk_score), 1), 0) AS avg_risk_score
            FROM login_attempts
            """
        ).fetchone()
        open_alerts_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM security_alerts WHERE status IN ('OPEN', 'INVESTIGATING')"
        ).fetchone()["cnt"]
        locked_accounts_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM account_lockouts WHERE is_active = 1 AND locked_until > ?",
            (now_dt.strftime("%Y-%m-%d %H:%M:%S"),),
        ).fetchone()["cnt"]

        where_clauses = []
        params: list = []
        if status_filter in ("SUCCESS", "FAILED"):
            where_clauses.append("status = ?")
            params.append(status_filter)
        if risk_filter in ("LOW", "MEDIUM", "HIGH"):
            where_clauses.append("risk_level = ?")
            params.append(risk_filter)
        if search_q:
            where_clauses.append(
                "(LOWER(username) LIKE LOWER(?) OR ip_address LIKE ? OR LOWER(device_name) LIKE LOWER(?) OR LOWER(reasons) LIKE LOWER(?))"
            )
            like_q = f"%{search_q}%"
            params.extend([like_q, like_q, like_q, like_q])

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        attempts_rows = conn.execute(
            f"""
            SELECT id, user_id, username, ip_address, user_agent, device_name, os_name, browser_name,
                   attempt_time, status, failed_attempts_count, risk_score, risk_level, is_suspicious, reasons
            FROM login_attempts
            {where_sql}
            ORDER BY attempt_time DESC, id DESC
            LIMIT ?
            """,
            (*params, limit),
        ).fetchall()

        dist_rows = conn.execute(
            "SELECT risk_level, COUNT(*) AS cnt FROM login_attempts GROUP BY risk_level"
        ).fetchall()
        risk_distribution = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
        for r in dist_rows:
            risk_distribution[r["risk_level"]] = int(r["cnt"])

        now_hour = now_dt.replace(minute=0, second=0, microsecond=0)
        timeline_buckets = []
        for idx in range(5, -1, -1):
            bucket_end = now_hour - timedelta(hours=idx * 4) + timedelta(hours=4)
            bucket_start = bucket_end - timedelta(hours=4)
            b_row = conn.execute(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN status = 'SUCCESS' AND is_suspicious = 0 THEN 1 ELSE 0 END), 0) AS normal_success,
                    COALESCE(SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END), 0) AS failed,
                    COALESCE(SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END), 0) AS suspicious
                FROM login_attempts
                WHERE attempt_time >= ? AND attempt_time < ?
                """,
                (bucket_start.strftime("%Y-%m-%d %H:%M:%S"), bucket_end.strftime("%Y-%m-%d %H:%M:%S")),
            ).fetchone()
            timeline_buckets.append(
                {
                    "label": bucket_start.strftime("%H:%M"),
                    "normal_success": int(b_row["normal_success"]),
                    "failed": int(b_row["failed"]),
                    "suspicious": int(b_row["suspicious"]),
                }
            )

        susp_rows = conn.execute(
            "SELECT reasons FROM login_attempts WHERE is_suspicious = 1"
        ).fetchall()
        signal_counts = {
            "Repeated Failures": 0,
            "Unknown IP": 0,
            "Unknown Device": 0,
            "Unusual Hour": 0,
            "Account Lockout": 0,
        }
        for sr in susp_rows:
            txt = sr["reasons"].lower()
            if "repeated failed" in txt or "succeeded after" in txt:
                signal_counts["Repeated Failures"] += 1
            if "unfamiliar ip" in txt:
                signal_counts["Unknown IP"] += 1
            if "unknown device" in txt:
                signal_counts["Unknown Device"] += 1
            if "unusual login hour" in txt:
                signal_counts["Unusual Hour"] += 1
            if "locked" in txt:
                signal_counts["Account Lockout"] += 1

        alert_status = request.args.get("alert_status", "ALL").upper()
        alert_sql = """
            SELECT a.*, l.ip_address, l.device_name, l.browser_name, l.status AS login_status, l.attempt_time
            FROM security_alerts a
            JOIN login_attempts l ON l.id = a.attempt_id
        """
        alert_params: list = []
        if alert_status in ("OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED"):
            alert_sql += " WHERE a.status = ?"
            alert_params.append(alert_status)
        alert_sql += (
            " ORDER BY CASE a.status WHEN 'OPEN' THEN 0 WHEN 'INVESTIGATING' THEN 1 ELSE 2 END, "
            "a.created_at DESC, a.id DESC LIMIT 30"
        )
        alerts_rows = conn.execute(alert_sql, alert_params).fetchall()

        lockout_rows = conn.execute(
            """
            SELECT *
            FROM account_lockouts
            ORDER BY is_active DESC, locked_at DESC, id DESC
            LIMIT 25
            """
        ).fetchall()

        failed_streaks = conn.execute(
            """
            SELECT *
            FROM failed_login_attempts
            ORDER BY is_active DESC, last_failed_at DESC, id DESC
            LIMIT 25
            """
        ).fetchall()

        failed_history = conn.execute(
            """
            SELECT id, username, ip_address, device_name, browser_name, attempt_time,
                   failed_attempts_count, risk_score, risk_level, reasons
            FROM login_attempts
            WHERE status = 'FAILED'
            ORDER BY attempt_time DESC, id DESC
            LIMIT 25
            """
        ).fetchall()

        suspicious_history = conn.execute(
            """
            SELECT id, username, ip_address, device_name, browser_name, attempt_time,
                   status, failed_attempts_count, risk_score, risk_level, reasons
            FROM login_attempts
            WHERE is_suspicious = 1
            ORDER BY attempt_time DESC, id DESC
            LIMIT 25
            """
        ).fetchall()

        notifications_rows = conn.execute(
            """
            SELECT id, attempt_id, lockout_id, username, event_type, priority,
                   recipient_email, subject, delivery_status, error_message, created_at
            FROM admin_notifications
            ORDER BY created_at DESC, id DESC
            LIMIT 25
            """
        ).fetchall()

        tracked_ips = conn.execute(
            """
            SELECT i.*, u.username
            FROM ip_addresses i
            JOIN users u ON u.id = i.user_id
            ORDER BY i.is_trusted ASC, i.last_seen DESC
            LIMIT 25
            """
        ).fetchall()
        tracked_devices = conn.execute(
            """
            SELECT d.*, u.username
            FROM device_info d
            JOIN users u ON u.id = d.user_id
            ORDER BY d.is_trusted ASC, d.last_seen DESC
            LIMIT 25
            """
        ).fetchall()

        # Registered users summary (never expose password_hash)
        registered_users = conn.execute(
            """
            SELECT
                u.id,
                u.username,
                u.email,
                u.role,
                u.is_active,
                u.created_at,
                (
                    SELECT MAX(la.attempt_time)
                    FROM login_attempts la
                    WHERE la.user_id = u.id
                ) AS last_attempt,
                (
                    SELECT al.locked_until
                    FROM account_lockouts al
                    WHERE LOWER(al.username) = LOWER(u.username) AND al.is_active = 1
                    ORDER BY al.id DESC LIMIT 1
                ) AS locked_until,
                (
                    SELECT al.id
                    FROM account_lockouts al
                    WHERE LOWER(al.username) = LOWER(u.username) AND al.is_active = 1
                    ORDER BY al.id DESC LIMIT 1
                ) AS active_lockout_id
            FROM users u
            ORDER BY u.role ASC, u.username ASC
            """
        ).fetchall()

        return jsonify(
            {
                "kpis": {
                    "total_logins": int(kpi_row["total_logins"]),
                    "successful_logins": int(kpi_row["successful_logins"]),
                    "failed_logins": int(kpi_row["failed_logins"]),
                    "suspicious_logins": int(kpi_row["suspicious_logins"]),
                    "locked_accounts": int(locked_accounts_cnt),
                    "open_alerts": int(open_alerts_cnt),
                    "avg_risk_score": float(kpi_row["avg_risk_score"]),
                },
                "charts": {
                    "timeline": timeline_buckets,
                    "risk_distribution": risk_distribution,
                    "signal_counts": signal_counts,
                },
                "registered_users": [dict(r) for r in registered_users],
                "recent_attempts": [dict(r) for r in attempts_rows],
                "alerts": [dict(r) for r in alerts_rows],
                "lockouts": [dict(r) for r in lockout_rows],
                "failed_streaks": [dict(r) for r in failed_streaks],
                "failed_history": [dict(r) for r in failed_history],
                "suspicious_history": [dict(r) for r in suspicious_history],
                "notifications": [dict(r) for r in notifications_rows],
                "tracked_ips": [dict(r) for r in tracked_ips],
                "tracked_devices": [dict(r) for r in tracked_devices],
            }
        )

    @app.route("/api/lockouts/<int:lockout_id>/unlock", methods=["POST"])
    @admin_required
    def api_unlock_account(lockout_id: int):
        if not validate_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403

        conn = get_db()
        row = conn.execute("SELECT * FROM account_lockouts WHERE id = ?", (lockout_id,)).fetchone()
        if row is None:
            return jsonify({"error": "Lockout record not found"}), 404

        now_str = datetime.now().replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """
            UPDATE account_lockouts
            SET is_active = 0, unlocked_at = ?, unlock_reason = 'MANUAL_ADMIN_UNLOCK'
            WHERE id = ?
            """,
            (now_str, lockout_id),
        )
        reset_failed_attempts(conn, row["username"])
        conn.commit()
        return jsonify({"ok": True, "lockout_id": lockout_id, "username": row["username"]})

    @app.route("/api/failed-attempts/<int:streak_id>/reset", methods=["POST"])
    @admin_required
    def api_reset_failed_streak(streak_id: int):
        if not validate_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        conn = get_db()
        row = conn.execute("SELECT id FROM failed_login_attempts WHERE id = ?", (streak_id,)).fetchone()
        if row is None:
            return jsonify({"error": "Failed attempt record not found"}), 404
        conn.execute(
            "UPDATE failed_login_attempts SET is_active = 0, attempt_count = 0 WHERE id = ?",
            (streak_id,),
        )
        conn.commit()
        return jsonify({"ok": True, "id": streak_id})

    @app.route("/api/alerts/<int:alert_id>/status", methods=["POST"])
    @admin_required
    def api_update_alert_status(alert_id: int):
        if not validate_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403

        data = request.get_json(silent=True) or {}
        new_status = str(data.get("status", "")).upper()
        trust_context = bool(data.get("trust_context", False))

        if new_status not in ("OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED"):
            return jsonify({"error": "Invalid alert status"}), 400

        conn = get_db()
        alert_row = conn.execute(
            """
            SELECT a.id, a.attempt_id, a.user_id, l.ip_address, l.device_name
            FROM security_alerts a
            JOIN login_attempts l ON l.id = a.attempt_id
            WHERE a.id = ?
            """,
            (alert_id,),
        ).fetchone()
        if alert_row is None:
            return jsonify({"error": "Security alert not found"}), 404

        resolved_at = (
            datetime.now().replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
            if new_status in ("RESOLVED", "DISMISSED")
            else None
        )
        conn.execute(
            "UPDATE security_alerts SET status = ?, resolved_at = ? WHERE id = ?",
            (new_status, resolved_at, alert_id),
        )

        if trust_context and alert_row["user_id"] is not None:
            conn.execute(
                "UPDATE ip_addresses SET is_trusted = 1, label = 'Admin Approved IP' WHERE user_id = ? AND ip_address = ?",
                (alert_row["user_id"], alert_row["ip_address"]),
            )
            conn.execute(
                "UPDATE device_info SET is_trusted = 1 WHERE user_id = ? AND device_name = ?",
                (alert_row["user_id"], alert_row["device_name"]),
            )

        conn.commit()
        return jsonify({"ok": True, "alert_id": alert_id, "status": new_status, "trusted": trust_context})

    @app.route("/api/ips/<int:ip_id>/toggle-trust", methods=["POST"])
    @admin_required
    def api_toggle_ip_trust(ip_id: int):
        if not validate_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        conn = get_db()
        row = conn.execute("SELECT id, is_trusted FROM ip_addresses WHERE id = ?", (ip_id,)).fetchone()
        if row is None:
            return jsonify({"error": "IP record not found"}), 404
        new_trust = 0 if row["is_trusted"] == 1 else 1
        new_label = "Admin Trusted IP" if new_trust == 1 else "Unverified IP"
        conn.execute(
            "UPDATE ip_addresses SET is_trusted = ?, label = ? WHERE id = ?",
            (new_trust, new_label, ip_id),
        )
        conn.commit()
        return jsonify({"ok": True, "id": ip_id, "is_trusted": new_trust})

    @app.route("/api/devices/<int:device_id>/toggle-trust", methods=["POST"])
    @admin_required
    def api_toggle_device_trust(device_id: int):
        if not validate_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403
        conn = get_db()
        row = conn.execute("SELECT id, is_trusted FROM device_info WHERE id = ?", (device_id,)).fetchone()
        if row is None:
            return jsonify({"error": "Device record not found"}), 404
        new_trust = 0 if row["is_trusted"] == 1 else 1
        conn.execute("UPDATE device_info SET is_trusted = ? WHERE id = ?", (new_trust, device_id))
        conn.commit()
        return jsonify({"ok": True, "id": device_id, "is_trusted": new_trust})

    @app.route("/api/simulate-login", methods=["POST"])
    @admin_required
    def api_simulate_login():
        """Execute a real authentication, lockout, detection, and email alert test."""
        if not validate_csrf():
            return jsonify({"error": "Invalid CSRF token"}), 403

        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        override_allowed = allow_context_override()
        ip_address = (
            str(data.get("ip_address", "")).strip() if override_allowed else ""
        ) or extract_client_ip()
        user_agent = (
            str(data.get("user_agent", "")).strip() if override_allowed else ""
        ) or request.headers.get("User-Agent", "Unknown")
        hour_raw = data.get("hour") if override_allowed else None

        if not username or not password:
            return jsonify({"error": "Username and password are required"}), 400

        try:
            ipaddress.ip_address(ip_address)
        except ValueError:
            return jsonify({"error": "Invalid IP address format"}), 400

        attempt_dt = datetime.now().replace(microsecond=0)
        if hour_raw not in (None, ""):
            try:
                hour_val = int(hour_raw)
                if not 0 <= hour_val <= 23:
                    raise ValueError
                attempt_dt = attempt_dt.replace(hour=hour_val, minute=20, second=0)
            except ValueError:
                return jsonify({"error": "Hour must be between 0 and 23"}), 400

        conn = get_db()
        result = process_login_attempt(
            conn,
            username=username,
            password=password,
            ip_address=ip_address,
            user_agent=user_agent,
            attempt_dt=attempt_dt,
        )
        return jsonify({"ok": True, "result": {k: v for k, v in result.items() if k != "user"}})

    # ------------------------------------------------------------------
    # Error Handlers
    # ------------------------------------------------------------------
    @app.errorhandler(404)
    def not_found(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint not found"}), 404
        return render_template("error.html", code=404, message="The requested page could not be found."), 404

    @app.errorhandler(500)
    def server_error(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error"}), 500
        return render_template("error.html", code=500, message="An unexpected server error occurred."), 500

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
