"""Automated tests covering all 10 security, account, lockout, countdown, and email scenarios."""

from __future__ import annotations

import os
import re
import smtplib
from datetime import datetime, timedelta

import pytest

from app import LOCKED_ACCOUNT_MESSAGE, create_app
from database import get_connection


@pytest.fixture()
def env_setup(tmp_path, monkeypatch):
    """Create isolated Flask test client and capture SMTP messages."""
    sent_emails = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=10):
            self.host = host
            self.port = port

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def ehlo(self):
            return (250, b"OK")

        def starttls(self):
            return (220, b"Ready")

        def login(self, user, password):
            return (235, b"Auth OK")

        def send_message(self, msg):
            sent_emails.append(msg)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)

    db_file = os.path.join(str(tmp_path), "test_security.db")
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_file,
            "SEED_SAMPLE_DATA": True,
            "ALLOW_CONTEXT_OVERRIDE": True,
            "IS_PRODUCTION": False,
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_PORT": 587,
            "SMTP_USE_TLS": True,
            "SMTP_USE_SSL": False,
            "SMTP_USERNAME": "soc-bot@gmail.com",
            "SMTP_PASSWORD": "app-password-1234",
            "SMTP_SENDER_EMAIL": "soc-bot@gmail.com",
            "ADMIN_EMAIL": "deepikaje24ad006@gmail.com",
        }
    )
    with app.test_client() as test_client:
        yield test_client, db_file, sent_emails


def extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "CSRF token missing from HTML"
    return match.group(1)


def test_backend_users_hashed_and_hidden_from_login_page(env_setup):
    test_client, db_file, _ = env_setup

    login_html = test_client.get("/login").get_data(as_text=True)
    assert "Login Defender" in login_html
    assert "SecureMind" not in login_html
    reg_html = test_client.get("/register").get_data(as_text=True)
    assert "Login Defender" in reg_html
    assert "SecureMind" not in reg_html
    for forbidden in ("Sample Accounts", "deepu", "123456", "gargi", "@gargi", "hema", "2006", "divya", "divyashree", "Admin@1234"):
        assert forbidden not in login_html

    conn = get_connection(db_file)
    try:
        rows = conn.execute("SELECT username, password_hash, role FROM users").fetchall()
        users_map = {r["username"]: r for r in rows}
        for uname, raw_pw in [("deepu", "123456"), ("gargi", "@gargi"), ("hema", "2006"), ("divya", "divyashree"), ("admin", "Admin@1234")]:
            assert uname in users_map
            assert users_map[uname]["password_hash"] != raw_pw
            assert ":" in users_map[uname]["password_hash"]

        # Verify predefined test users have no hardcoded/default IP assignments
        predefined_ip_cnt = conn.execute(
            """
            SELECT COUNT(*)
            FROM ip_addresses i
            JOIN users u ON u.id = i.user_id
            WHERE u.username IN ('deepu', 'gargi', 'hema', 'divya')
            """
        ).fetchone()[0]
        assert predefined_ip_cnt == 0
    finally:
        conn.close()


def test_deepu_and_gargi_login_and_user_dashboard_restrictions(env_setup):
    test_client, _, _ = env_setup

    # Login with deepu's correct credentials
    csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
    res_deepu = test_client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "deepu",
            "password": "123456",
            "override_ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
            "override_hour": "14",
        },
        follow_redirects=False,
    )
    assert res_deepu.status_code == 302
    assert "/portal" in res_deepu.headers["Location"]

    portal_html = test_client.get("/portal").get_data(as_text=True)
    assert "Login Defender" in portal_html
    assert "SecureMind" not in portal_html
    assert "Welcome, deepu" in portal_html
    assert "Previous Successful Login" in portal_html
    assert "Failed Login History" in portal_html
    assert "Personal Login Activity" in portal_html

    # Normal user cannot access admin dashboard or admin API
    assert test_client.get("/dashboard", follow_redirects=False).status_code == 302
    assert test_client.get("/api/dashboard").status_code == 403

    test_client.post("/logout", data={"csrf_token": extract_csrf(portal_html)})

    # Login with gargi's correct credentials
    csrf2 = extract_csrf(test_client.get("/login").get_data(as_text=True))
    res_gargi = test_client.post(
        "/login",
        data={
            "csrf_token": csrf2,
            "username": "gargi",
            "password": "@gargi",
            "override_ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
            "override_hour": "14",
        },
        follow_redirects=False,
    )
    assert res_gargi.status_code == 302
    assert "/portal" in res_gargi.headers["Location"]
    assert "Welcome, gargi" in test_client.get("/portal").get_data(as_text=True)


def test_five_failures_lockout_ui_countdown_email_block_and_expiry(env_setup):
    test_client, db_file, sent_emails = env_setup

    # 5 consecutive wrong password attempts for hema
    for idx in range(5):
        csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
        resp = test_client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "username": "hema",
                "password": f"wrong{idx}",
                "override_ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
                "override_hour": "14",
            },
        )
        html = resp.get_data(as_text=True)
        if idx < 4:
            assert resp.status_code == 401
            assert "Invalid username or password" in html
            assert f"Failed attempt {idx + 1}/5" in html
            assert f"{idx + 1}/5" in html
        else:
            assert resp.status_code == 423
            assert "ACCOUNT TEMPORARILY LOCKED" in html
            assert 'id="lockout-countdown"' in html
            assert 'data-locked-until="' in html
            # Form hidden and inputs/submit disabled
            assert 'id="login-form"' in html
            assert "disabled" in html

    # Refreshing /login keeps lockout active and countdown visible (cannot bypass via refresh)
    refresh_html = test_client.get("/login").get_data(as_text=True)
    assert "ACCOUNT TEMPORARILY LOCKED" in refresh_html
    assert 'id="lockout-countdown"' in refresh_html

    # Admin email notification verified:
    # Attempts 1-4 MUST NOT send emails; ONLY the 5th lockout attempt sends 1 HIGH PRIORITY email.
    assert len(sent_emails) == 1
    fifth_email = sent_emails[-1]
    assert fifth_email["To"] == "deepikaje24ad006@gmail.com"
    assert "Five Failed Login Attempts" in fifth_email["Subject"]
    assert fifth_email["X-Priority"] == "1"
    body = fifth_email.get_content()
    assert "LOGIN DEFENDER – SECURITY NOTIFICATION" in body
    assert "Login Defender Admin Dashboard" in body
    assert "HIGH PRIORITY SECURITY ALERT" in body
    assert "Username: hema" in body
    assert "Event Type: Five Failed Login Attempts" in body
    assert "Date:" in body
    assert "Time:" in body
    assert "Risk Score: 100/100" in body
    assert "Reason:" in body
    assert "Failed Attempts: 5/5" in body
    assert "Account Status: TEMPORARILY LOCKED" in body
    assert "Lockout Duration: 15 Minutes" in body

    # Login attempt during lock period remains blocked AND must NOT send duplicate lockout email
    csrf_blocked = extract_csrf(refresh_html)
    blocked = test_client.post(
        "/login",
        data={
            "csrf_token": csrf_blocked,
            "username": "hema",
            "password": "2006",
            "override_hour": "14",
        },
    )
    assert blocked.status_code == 423
    assert LOCKED_ACCOUNT_MESSAGE in blocked.get_data(as_text=True)
    assert len(sent_emails) == 1

    # Simulate 15-minute lockout expiry in backend DB
    conn = get_connection(db_file)
    try:
        past_ts = (datetime.now() - timedelta(minutes=16)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            "UPDATE account_lockouts SET locked_until = ? WHERE username = 'hema' AND is_active = 1",
            (past_ts,),
        )
        conn.commit()
    finally:
        conn.close()

    # Backend status endpoint expires lockout and restores login form
    status_json = test_client.get("/api/lockout-status").get_json()
    assert status_json["locked"] is False

    restored_html = test_client.get("/login").get_data(as_text=True)
    assert "ACCOUNT TEMPORARILY LOCKED" not in restored_html

    # Valid login now succeeds
    csrf_ok = extract_csrf(restored_html)
    success = test_client.post(
        "/login",
        data={
            "csrf_token": csrf_ok,
            "username": "hema",
            "password": "2006",
            "override_ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
            "override_hour": "14",
        },
        follow_redirects=False,
    )
    assert success.status_code == 302
    assert "/portal" in success.headers["Location"]


def test_new_cycle_after_lockout_expiry_starts_at_one_not_six(env_setup):
    test_client, db_file, sent_emails = env_setup

    # Cycle 1: 5 consecutive failures for divya -> 1/5 .. 5/5 -> locked
    for idx in range(5):
        csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
        resp = test_client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "username": "divya",
                "password": "wrong_password",
                "override_hour": "14",
            },
        )
        html = resp.get_data(as_text=True)
        expected_status = 423 if idx == 4 else 401
        assert resp.status_code == expected_status
        assert f"{idx + 1}/5" in html

    # Verify DB recorded exact sequence 1, 2, 3, 4, 5
    conn = get_connection(db_file)
    try:
        counts = [
            r[0]
            for r in conn.execute(
                "SELECT failed_attempts_count FROM login_attempts WHERE username = 'divya' ORDER BY id ASC"
            ).fetchall()
        ]
        assert counts == [1, 2, 3, 4, 5]
        streak = conn.execute(
            "SELECT attempt_count, is_active FROM failed_login_attempts WHERE username = 'divya'"
        ).fetchone()
        assert streak["attempt_count"] == 5 and streak["is_active"] == 1

        # Simulate 15 minutes passing
        past_ts = (datetime.now() - timedelta(minutes=16)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            "UPDATE account_lockouts SET locked_until = ? WHERE username = 'divya' AND is_active = 1",
            (past_ts,),
        )
        conn.commit()
    finally:
        conn.close()

    # Lockout expires -> counter resets to 0
    assert test_client.get("/api/lockout-status").get_json()["locked"] is False

    # Cycle 2 (within 15 min window): 1st and 2nd wrong passwords must display 1/5 and 2/5, never 6/5
    # and must NOT send admin emails before the 5th failure
    emails_before_cycle2 = len(sent_emails)
    for expected in (1, 2):
        csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
        resp = test_client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "username": "divya",
                "password": "wrong_again",
                "override_hour": "14",
            },
        )
        html = resp.get_data(as_text=True)
        assert resp.status_code == 401
        assert f"Failed attempt {expected}/5" in html
        assert "6/5" not in html and "6 failures" not in html
    assert len(sent_emails) == emails_before_cycle2

    # Successful login resets counter to 0 and does not count as failed attempt
    csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
    ok = test_client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "divya",
            "password": "divyashree",
            "override_hour": "14",
        },
        follow_redirects=False,
    )
    assert ok.status_code == 302

    conn = get_connection(db_file)
    try:
        streak = conn.execute(
            "SELECT attempt_count, is_active FROM failed_login_attempts WHERE username = 'divya'"
        ).fetchone()
        assert streak["attempt_count"] == 0 and streak["is_active"] == 0
        latest = conn.execute(
            "SELECT status, failed_attempts_count FROM login_attempts WHERE username = 'divya' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert latest["status"] == "SUCCESS" and latest["failed_attempts_count"] == 0
    finally:
        conn.close()


def test_admin_dashboard_auth_and_registered_users_and_nonexistent_user_error(env_setup):
    test_client, _, _ = env_setup

    # Unauthenticated direct access to dashboard & API denied
    assert test_client.get("/dashboard", follow_redirects=False).status_code == 302
    assert test_client.get("/api/dashboard").status_code == 401

    # Nonexistent username produces identical generic message as wrong password
    csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
    r_unknown = test_client.post(
        "/login",
        data={"csrf_token": csrf, "username": "no_such_person", "password": "bad"},
    )
    r_known = test_client.post(
        "/login",
        data={"csrf_token": csrf, "username": "divya", "password": "bad"},
    )
    assert r_unknown.status_code == 401 and r_known.status_code == 401
    assert "Invalid username or password" in r_unknown.get_data(as_text=True)
    assert "Invalid username or password" in r_known.get_data(as_text=True)

    # Admin logs in -> opens /dashboard and sees registered users
    admin_resp = test_client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "admin",
            "password": "Admin@1234",
            "override_ip": "127.0.0.1",
            "override_hour": "14",
        },
        follow_redirects=False,
    )
    assert admin_resp.status_code == 302
    assert "/dashboard" in admin_resp.headers["Location"]

    dash_html = test_client.get("/dashboard").get_data(as_text=True)
    assert "Login Defender" in dash_html
    assert "SecureMind" not in dash_html

    dash_json = test_client.get("/api/dashboard").get_json()
    usernames = {u["username"] for u in dash_json["registered_users"]}
    assert {"admin", "deepu", "gargi", "hema", "divya"} <= usernames


def test_production_ignores_simulated_ip_override(tmp_path):
    db_file = os.path.join(str(tmp_path), "prod.db")
    app = create_app(
        {
            "TESTING": False,
            "DEBUG": False,
            "IS_PRODUCTION": True,
            "ALLOW_CONTEXT_OVERRIDE": False,
            "DATABASE_PATH": db_file,
            "SEED_SAMPLE_DATA": True,
        }
    )
    with app.test_client() as tc:
        login_html = tc.get("/login").get_data(as_text=True)
        assert "Development Context Override" not in login_html
        csrf = extract_csrf(login_html)
        tc.post(
            "/login",
            data={
                "csrf_token": csrf,
                "username": "deepu",
                "password": "123456",
                "override_ip": "203.0.113.99",
            },
        )
    conn = get_connection(db_file)
    try:
        row = conn.execute(
            "SELECT ip_address FROM login_attempts WHERE username = 'deepu' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert row["ip_address"] == "127.0.0.1"
    finally:
        conn.close()


def test_only_four_security_events_send_admin_emails_without_duplicates(env_setup):
    test_client, _, sent_emails = env_setup
    win_chrome_126 = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36"
    )
    win_chrome_120_different_os = (
        "Mozilla/5.0 (Windows NT 6.1; Win64; x64) "
        "AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
    )

    # 1. Normal successful logins (3 daytime logins at 10-14h) -> 0 emails sent
    for hr in ("10", "12", "14"):
        csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
        resp = test_client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "username": "deepu",
                "password": "123456",
                "override_ip": "127.0.0.1",
                "override_ua": win_chrome_126,
                "override_hour": hr,
            },
            follow_redirects=False,
        )
        assert resp.status_code == 302
        portal_html = test_client.get("/portal").get_data(as_text=True)
        test_client.post("/logout", data={"csrf_token": extract_csrf(portal_html)})
    assert len(sent_emails) == 0

    # 2. Unfamiliar IP Address -> sends 1 email
    csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
    test_client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "deepu",
            "password": "123456",
            "override_ip": "203.0.113.55",
            "override_ua": win_chrome_126,
            "override_hour": "14",
        },
        follow_redirects=False,
    )
    assert len(sent_emails) == 1
    ip_body = sent_emails[-1].get_content()
    assert "Event Type: Unfamiliar IP Address" in ip_body
    assert "Username: deepu" in ip_body
    assert "Risk Score:" in ip_body
    assert "Reason:" in ip_body
    portal_html = test_client.get("/portal").get_data(as_text=True)
    test_client.post("/logout", data={"csrf_token": extract_csrf(portal_html)})

    # Duplicate check: repeating the exact same unfamiliar IP event immediately does not resend
    csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
    test_client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "deepu",
            "password": "123456",
            "override_ip": "203.0.113.55",
            "override_ua": win_chrome_126,
            "override_hour": "14",
        },
        follow_redirects=False,
    )
    assert len(sent_emails) == 1
    portal_html = test_client.get("/portal").get_data(as_text=True)
    test_client.post("/logout", data={"csrf_token": extract_csrf(portal_html)})

    # 3. Unusual Login Time (outside deepu's normal 10:00-14:59 daytime pattern, e.g. 22:15) -> sends 1 email
    csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
    test_client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "deepu",
            "password": "123456",
            "override_ip": "127.0.0.1",
            "override_ua": win_chrome_126,
            "override_hour": "22",
        },
        follow_redirects=False,
    )
    assert len(sent_emails) == 2
    time_body = sent_emails[-1].get_content()
    assert "Event Type: Unusual Login Time" in time_body
    assert "Unusual login time" in time_body
    portal_html = test_client.get("/portal").get_data(as_text=True)
    test_client.post("/logout", data={"csrf_token": extract_csrf(portal_html)})

    # 4. Unfamiliar Device (same browser name "Chrome" but different OS/version fingerprint!) -> sends 1 email
    csrf = extract_csrf(test_client.get("/login").get_data(as_text=True))
    test_client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "username": "deepu",
            "password": "123456",
            "override_ip": "127.0.0.1",
            "override_ua": win_chrome_120_different_os,
            "override_hour": "14",
        },
        follow_redirects=False,
    )
    assert len(sent_emails) == 3
    dev_body = sent_emails[-1].get_content()
    assert "Event Type: Unfamiliar Device" in dev_body
    assert "Unfamiliar device" in dev_body
    portal_html = test_client.get("/portal").get_data(as_text=True)
    test_client.post("/logout", data={"csrf_token": extract_csrf(portal_html)})


def test_smtp_error_handled_gracefully_without_crashing(tmp_path, monkeypatch):
    def broken_smtp(*args, **kwargs):
        raise ConnectionRefusedError("SMTP unreachable")

    monkeypatch.setattr(smtplib, "SMTP", broken_smtp)
    db_file = os.path.join(str(tmp_path), "smtp_err.db")
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_file,
            "SEED_SAMPLE_DATA": True,
            "ALLOW_CONTEXT_OVERRIDE": True,
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_PORT": 587,
            "SMTP_USERNAME": "bot@gmail.com",
            "SMTP_PASSWORD": "secret",
            "ADMIN_EMAIL": "deepikaje24ad006@gmail.com",
        }
    )
    with app.test_client() as tc:
        csrf = extract_csrf(tc.get("/login").get_data(as_text=True))
        resp = tc.post(
            "/login",
            data={
                "csrf_token": csrf,
                "username": "alice",
                "password": "Alice@1234",
                "override_ip": "198.51.100.200",
                "override_ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
                "override_hour": "14",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 302
        assert "/portal" in resp.headers["Location"]

    conn = get_connection(db_file)
    try:
        row = conn.execute(
            "SELECT event_type, delivery_status, error_message FROM admin_notifications ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert row["event_type"] == "Unfamiliar IP Address"
        assert row["delivery_status"] == "FAILED"
        assert "SMTP unreachable" in row["error_message"]
    finally:
        conn.close()
