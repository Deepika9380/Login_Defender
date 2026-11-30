# Login Defender — Suspicious Login Activity Detection System

A full-stack cybersecurity engineering mini-project built with **Python Flask**, **SQLite**, and **HTML/CSS/JavaScript** that monitors login attempts, enforces a strict 5-attempt / 15-minute account lockout with a backend-synced countdown timer, detects suspicious login activity, sends SMTP email alerts to the administrator, and provides role-protected Admin and User dashboards.

## Key Features

- **Backend-Seeded Accounts & Hashed Passwords**: Accounts are seeded securely in SQLite using `Werkzeug` salted password hashing; zero credentials are exposed in frontend HTML or JavaScript.
- **5-Attempt Lockout & Live Countdown**: Tracks failed attempts per account and IP address in SQLite (`failed_login_attempts` and `account_lockouts`). On the 5th consecutive failed attempt, the account locks for 15 minutes, the login form hides/disables, a live `MM:SS` countdown synced to the backend expiry timestamp appears, and the form restores automatically when expired.
- **Rule-Based Suspicious Activity Detection**: Detects repeated failures, unfamiliar IP addresses, unknown devices/browsers, and unusual hours (`00:00–05:59`), assigning a `0–100` risk score.
- **Admin SMTP Email Notifications**: Automatically emails `ADMIN_EMAIL` via SMTP (`python-dotenv`) on incorrect passwords, 3+ failed attempts, 5th failed attempt (`HIGH PRIORITY SECURITY ALERT`), locked-account login attempts, and suspicious logins, logging every email in `admin_notifications`.
- **Role-Protected Dashboards**:
  - **Admin Dashboard (`/dashboard`)**: View all registered users, KPIs, charts, locked accounts (with manual **Unlock Account**), failed login history, suspicious activities, security alerts, and email notification logs.
  - **User Dashboard (`/portal`)**: Welcome message, security status, previous successful login, failed login history, suspicious activity warnings, and personal login activity.

## Email Configuration (`.env`)

Copy `.env.example` to `.env` and configure your Gmail App Password:

```powershell
Copy-Item .env.example .env
```

Set in `.env`:
- `ADMIN_EMAIL=deepikaje24ad006@gmail.com`
- `SMTP_HOST=smtp.gmail.com`
- `SMTP_PORT=587`
- `SMTP_USERNAME=your-gmail@gmail.com`
- `SMTP_PASSWORD=your-16-char-gmail-app-password`

## Windows PowerShell Setup & Run Commands

Use **Windows PowerShell** (standard user terminal; administrator privileges are not required).

```powershell
cd C:\Users\gowda\OneDrive\Desktop\SecureMind_AI
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python database.py
python app.py
```

Open your browser to: `http://127.0.0.1:5000`

### Run Automated Tests

```powershell
python -m pytest -v
```
