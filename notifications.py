"""SMTP admin email notification service for the 4 critical security events."""

from __future__ import annotations

import smtplib
import sqlite3
from datetime import datetime, timedelta
from email.message import EmailMessage


def determine_security_notification(
    *,
    account_locked: bool,
    locked_attempt_blocked: bool,
    triggered_rules: list[str],
) -> tuple[str | None, str]:
    """
    Determine whether an admin email notification should be sent.

    ONLY these four security events trigger admin emails:
    1. Five Failed Login Attempts (when account locks on 5th consecutive failure)
    2. Unfamiliar IP Address (UNKNOWN_IP)
    3. Unusual Login Time (UNUSUAL_HOUR)
    4. Unfamiliar Device (UNKNOWN_DEVICE)

    Normal logins, 1st-4th failures without other signals, and repeated attempts
    while already locked do NOT trigger emails.
    """
    if locked_attempt_blocked:
        return None, "NORMAL"

    events: list[str] = []
    if account_locked:
        events.append("Five Failed Login Attempts")
    if "UNKNOWN_IP" in triggered_rules:
        events.append("Unfamiliar IP Address")
    if "UNUSUAL_HOUR" in triggered_rules:
        events.append("Unusual Login Time")
    if "UNKNOWN_DEVICE" in triggered_rules:
        events.append("Unfamiliar Device")

    if not events:
        return None, "NORMAL"

    event_type = ", ".join(events)
    priority = "HIGH" if (account_locked or len(events) >= 2) else "HIGH"
    return event_type, priority


def build_email_content(
    *,
    event_type: str,
    priority: str,
    username: str,
    login_status: str,
    ip_address: str,
    device_name: str,
    browser_name: str,
    os_name: str,
    attempt_time: str,
    failed_attempts_count: int,
    risk_score: int,
    risk_level: str,
    reason: str,
    account_locked: bool = False,
    locked_until: str | None = None,
) -> tuple[str, str]:
    """Construct subject and plain-text email body containing required fields."""
    date_part, _, time_part = attempt_time.partition(" ")
    if not time_part:
        time_part = attempt_time

    if account_locked:
        subject = f"SECURITY ALERT – {event_type} ({username})"
    else:
        subject = f"SECURITY ALERT – {event_type} Detected ({username})"

    account_status = "TEMPORARILY LOCKED" if account_locked else "ACTIVE"

    lines = []
    if account_locked:
        lines.append("HIGH PRIORITY SECURITY ALERT")
    lines.extend(
        [
            "LOGIN DEFENDER – SECURITY NOTIFICATION",
            "Suspicious login activity detected!",
            "",
            f"Username: {username}",
            f"Event Type: {event_type}",
            f"Date: {date_part}",
            f"Time: {time_part}",
            f"Risk Score: {risk_score}/100 ({risk_level})",
            f"Reason: {reason}",
            f"Login Status: {login_status}",
            f"IP Address: {ip_address}",
            f"Device Information: {device_name} (OS: {os_name})",
            f"Browser Information: {browser_name}",
            f"Failed Attempts: {failed_attempts_count}/5",
            f"Account Status: {account_status}",
        ]
    )
    if account_locked:
        lines.append("Lockout Duration: 15 Minutes")
        if locked_until:
            lines.append(f"Lockout Expires At: {locked_until}")

    lines.extend(
        [
            "",
            "Please investigate this activity through the Login Defender Admin Dashboard.",
        ]
    )
    return subject, "\n".join(lines)


def _is_duplicate_notification(
    conn: sqlite3.Connection,
    *,
    attempt_id: int | None,
    lockout_id: int | None,
    username: str,
    event_type: str,
    attempt_time: str,
) -> bool:
    """Prevent duplicate admin emails for the exact same security event."""
    if attempt_id is not None:
        same_attempt = conn.execute(
            "SELECT 1 FROM admin_notifications WHERE attempt_id = ? AND delivery_status = 'SENT' LIMIT 1",
            (attempt_id,),
        ).fetchone()
        if same_attempt:
            return True

    if lockout_id is not None:
        same_lockout = conn.execute(
            "SELECT 1 FROM admin_notifications WHERE lockout_id = ? AND delivery_status = 'SENT' LIMIT 1",
            (lockout_id,),
        ).fetchone()
        if same_lockout:
            return True

    # Also suppress identical (username, event_type) sent within the last 60 seconds
    try:
        cutoff = (
            datetime.strptime(attempt_time, "%Y-%m-%d %H:%M:%S") - timedelta(seconds=60)
        ).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return False

    recent_same = conn.execute(
        """
        SELECT 1 FROM admin_notifications
        WHERE LOWER(username) = LOWER(?)
          AND event_type = ?
          AND delivery_status = 'SENT'
          AND created_at >= ?
          AND created_at <= ?
        LIMIT 1
        """,
        (username, event_type, cutoff, attempt_time),
    ).fetchone()
    return recent_same is not None


def send_admin_notification(
    conn: sqlite3.Connection,
    app_config: dict,
    *,
    attempt_id: int | None,
    lockout_id: int | None,
    username: str,
    login_status: str,
    ip_address: str,
    device_name: str,
    browser_name: str,
    os_name: str,
    attempt_time: str,
    failed_attempts_count: int,
    risk_score: int,
    risk_level: str,
    is_suspicious: bool,
    reason: str,
    triggered_rules: list[str] | None = None,
    account_locked: bool = False,
    locked_attempt_blocked: bool = False,
    locked_until: str | None = None,
) -> dict:
    """
    Send SMTP notification ONLY for the 4 critical security events without duplicates.

    Any SMTP failure is caught and recorded without interrupting login execution.
    """
    rules = list(triggered_rules or [])
    event_type, priority = determine_security_notification(
        account_locked=account_locked,
        locked_attempt_blocked=locked_attempt_blocked,
        triggered_rules=rules,
    )

    if event_type is None:
        return {
            "notification_id": None,
            "event_type": None,
            "priority": "NONE",
            "delivery_status": "NOT_TRIGGERED",
            "error_message": None,
        }

    if _is_duplicate_notification(
        conn,
        attempt_id=attempt_id,
        lockout_id=lockout_id,
        username=username,
        event_type=event_type,
        attempt_time=attempt_time,
    ):
        return {
            "notification_id": None,
            "event_type": event_type,
            "priority": priority,
            "delivery_status": "DUPLICATE_SUPPRESSED",
            "error_message": None,
        }

    subject, body = build_email_content(
        event_type=event_type,
        priority=priority,
        username=username,
        login_status=login_status,
        ip_address=ip_address,
        device_name=device_name,
        browser_name=browser_name,
        os_name=os_name,
        attempt_time=attempt_time,
        failed_attempts_count=failed_attempts_count,
        risk_score=risk_score,
        risk_level=risk_level,
        reason=reason,
        account_locked=account_locked,
        locked_until=locked_until,
    )

    smtp_host = str(app_config.get("SMTP_HOST", "") or "").strip()
    smtp_port = int(app_config.get("SMTP_PORT", 587) or 587)
    use_tls = bool(app_config.get("SMTP_USE_TLS", True))
    use_ssl = bool(app_config.get("SMTP_USE_SSL", False))
    smtp_user = str(app_config.get("SMTP_USERNAME", "") or "").strip()
    smtp_pass = str(app_config.get("SMTP_PASSWORD", "") or "")
    sender_email = str(
        app_config.get("SMTP_SENDER_EMAIL", "") or smtp_user or "noreply@logindefender.local"
    ).strip()
    admin_email = str(app_config.get("ADMIN_EMAIL", "") or "").strip()
    timeout = int(app_config.get("SMTP_TIMEOUT_SECONDS", 10) or 10)

    delivery_status = "SKIPPED"
    error_message: str | None = None

    if not smtp_host or not admin_email:
        error_message = "SMTP_HOST or ADMIN_EMAIL is not configured in environment variables."
    elif "gmail.com" in smtp_host.lower() and (not smtp_user or not smtp_pass):
        error_message = (
            "Gmail SMTP requires SMTP_USERNAME and SMTP_PASSWORD (App Password) in .env."
        )
    else:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = sender_email
        msg["To"] = admin_email
        if priority == "HIGH":
            msg["X-Priority"] = "1"
            msg["Importance"] = "High"
        msg.set_content(body)

        try:
            if use_ssl:
                with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=timeout) as server:
                    if smtp_user and smtp_pass:
                        server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(smtp_host, smtp_port, timeout=timeout) as server:
                    server.ehlo()
                    if use_tls:
                        server.starttls()
                        server.ehlo()
                    if smtp_user and smtp_pass:
                        server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            delivery_status = "SENT"
        except Exception as exc:  # noqa: BLE001 - isolate SMTP errors from login execution
            delivery_status = "FAILED"
            error_message = str(exc)[:400]

    cur = conn.execute(
        """
        INSERT INTO admin_notifications (
            attempt_id, lockout_id, username, event_type, priority,
            recipient_email, subject, body, delivery_status, error_message, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            attempt_id,
            lockout_id,
            username,
            event_type,
            priority,
            admin_email or "unconfigured",
            subject,
            body,
            delivery_status,
            error_message,
            attempt_time,
        ),
    )
    conn.commit()

    return {
        "notification_id": int(cur.lastrowid),
        "event_type": event_type,
        "priority": priority,
        "delivery_status": delivery_status,
        "error_message": error_message,
    }
