"""Rule-based suspicious login activity detection engine and device fingerprinter."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
import sqlite3
from typing import Mapping

from config import Config


@dataclass
class DeviceProfile:
    """Parsed client device summary and fingerprint derived from HTTP request metadata."""

    device_name: str
    browser_name: str
    os_name: str
    user_agent: str
    device_type: str = "Desktop"
    device_fingerprint: str = ""


@dataclass
class DetectionResult:
    """Output of evaluating a login attempt against security rules."""

    risk_score: int
    risk_level: str
    is_suspicious: bool
    reasons: list[str] = field(default_factory=list)
    triggered_rules: list[str] = field(default_factory=list)
    alert_title: str = ""

    @property
    def reason_text(self) -> str:
        """Human-readable summary of all detection reasons."""
        if not self.reasons:
            return "Normal login activity"
        return "; ".join(self.reasons)


def parse_user_agent(
    user_agent: str | None,
    headers: Mapping[str, str] | None = None,
) -> DeviceProfile:
    """Extract browser, OS, device type, and a normalized device fingerprint."""
    ua = (user_agent or "").strip()
    if not ua:
        return DeviceProfile(
            device_name="Unknown Client",
            browser_name="Unknown",
            os_name="Unknown",
            user_agent="Unknown",
            device_type="Unknown",
            device_fingerprint="unknown|unknown|unknown",
        )

    lower = ua.lower()

    # Detect OS
    if "windows" in lower:
        os_name = "Windows"
    elif "android" in lower:
        os_name = "Android"
    elif "iphone" in lower or "ipad" in lower or "ios" in lower:
        os_name = "iOS"
    elif "mac os" in lower or "macintosh" in lower:
        os_name = "macOS"
    elif "linux" in lower:
        os_name = "Linux"
    else:
        os_name = "Unknown OS"

    # Detect Device Type
    if "headless" in lower or "curl/" in lower or "python" in lower or "postman" in lower:
        device_type = "Automated/CLI"
    elif "ipad" in lower or "tablet" in lower:
        device_type = "Tablet"
    elif "mobile" in lower or "iphone" in lower or "android" in lower:
        device_type = "Mobile"
    else:
        device_type = "Desktop"

    # Detect Browser / Client
    if "brave" in lower:
        browser_name = "Brave"
    elif "edg/" in lower or "edge/" in lower:
        browser_name = "Edge"
    elif "opr/" in lower or "opera" in lower:
        browser_name = "Opera"
    elif "chrome/" in lower and "chromium" not in lower:
        browser_name = "Chrome"
    elif "chromium/" in lower:
        browser_name = "Chromium"
    elif "firefox/" in lower:
        browser_name = "Firefox"
    elif "safari/" in lower and "chrome/" not in lower:
        browser_name = "Safari"
    elif "curl/" in lower:
        browser_name = "curl"
    elif "python" in lower:
        browser_name = "Python Client"
    elif "postman" in lower:
        browser_name = "Postman"
    else:
        match = re.match(r"^([A-Za-z0-9._-]+)", ua)
        browser_name = match.group(1)[:24] if match else "Unknown Browser"

    # Include available client-hint headers & normalized UA details in fingerprint
    ch_platform = ""
    ch_mobile = ""
    ch_ua = ""
    if headers:
        ch_platform = str(headers.get("Sec-CH-UA-Platform", "")).strip('" ')
        ch_mobile = str(headers.get("Sec-CH-UA-Mobile", "")).strip()
        ch_ua = str(headers.get("Sec-CH-UA", "")).strip()

    # Extract major browser version & OS/platform token so different devices/browsers are distinguished
    ver_match = re.search(r"(?:chrome|firefox|edg|edge|safari|opera|opr|curl)/(\d+)", lower)
    major_ver = ver_match.group(1) if ver_match else "0"
    plat_match = re.search(r"\(([^)]+)\)", ua)
    plat_detail = plat_match.group(1).strip() if plat_match else ""

    raw_sig = "|".join(
        [
            browser_name.lower(),
            major_ver,
            os_name.lower(),
            device_type.lower(),
            plat_detail.lower(),
            ch_platform.lower(),
            ch_mobile.lower(),
            ch_ua.lower(),
        ]
    )
    fp_hash = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()[:16]
    device_fingerprint = f"{browser_name.lower()}|{os_name.lower()}|{device_type.lower()}|{fp_hash}"
    device_name = f"{browser_name} on {os_name}"

    return DeviceProfile(
        device_name=device_name,
        browser_name=browser_name,
        os_name=os_name,
        user_agent=ua[:300],
        device_type=device_type,
        device_fingerprint=device_fingerprint,
    )


def get_risk_level(score: int) -> str:
    """Map numeric score (0-100) to LOW, MEDIUM, or HIGH risk level."""
    if score >= Config.HIGH_RISK_THRESHOLD:
        return "HIGH"
    if score >= Config.MEDIUM_RISK_THRESHOLD:
        return "MEDIUM"
    return "LOW"


def _is_unusual_time_for_user(
    conn: sqlite3.Connection,
    *,
    user_id: int | None,
    attempt_dt: datetime,
) -> tuple[bool, str | None]:
    """Check fixed off-hours and the user's historical normal login hour pattern."""
    hour = attempt_dt.hour
    time_label = attempt_dt.strftime("%H:%M")

    # 1. Standard late-night / early-morning off-hours window (00:00 - 05:59)
    if Config.UNUSUAL_HOURS_START <= hour < Config.UNUSUAL_HOURS_END:
        return True, f"Unusual login time ({time_label}, outside normal 06:00-23:59)"

    # 2. Compare against user's established normal login pattern (requires >= 3 clean logins)
    if user_id is not None:
        rows = conn.execute(
            """
            SELECT attempt_time
            FROM login_attempts
            WHERE user_id = ? AND status = 'SUCCESS' AND is_suspicious = 0
            ORDER BY attempt_time DESC
            LIMIT 25
            """,
            (user_id,),
        ).fetchall()
        if len(rows) >= 3:
            hours = []
            for r in rows:
                try:
                    hours.append(datetime.strptime(r["attempt_time"], "%Y-%m-%d %H:%M:%S").hour)
                except ValueError:
                    continue
            if len(hours) >= 3:
                min_h = max(0, min(hours) - 2)
                max_h = min(23, max(hours) + 2)
                if not (min_h <= hour <= max_h):
                    return (
                        True,
                        f"Unusual login time ({time_label}, outside user's normal {min(hours):02d}:00-{max(hours):02d}:59 pattern)",
                    )

    return False, None


def evaluate_login_attempt(
    conn: sqlite3.Connection,
    *,
    user_id: int | None,
    username: str,
    ip_address: str,
    device_profile: DeviceProfile,
    password_valid: bool,
    attempt_dt: datetime,
    consecutive_failures: int | None = None,
) -> DetectionResult:
    """
    Evaluate a login attempt against rule-based security heuristics.

    Rules implemented:
    1. Repeated failed login attempts (active consecutive cycle) -> High risk
    2. Unknown / untrusted IP address for known user -> Medium risk
    3. Unknown / untrusted device fingerprint for known user -> Medium risk
    4. Unusual login time (off-hours or outside user's normal pattern) -> Medium risk
    5. Multiple suspicious signals -> High risk
    """
    score = 0
    reasons: list[str] = []
    triggered_rules: list[str] = []
    suspicious_signal_count = 0

    # 1. Failed login & consecutive failures check
    if consecutive_failures is None:
        streak_row = conn.execute(
            """
            SELECT COALESCE(SUM(attempt_count), 0) AS cnt
            FROM failed_login_attempts
            WHERE LOWER(username) = LOWER(?) AND is_active = 1
            """,
            (username,),
        ).fetchone()
        active_prior = int(streak_row["cnt"]) if streak_row else 0
        effective_failures = active_prior if password_valid else (active_prior + 1)
    else:
        effective_failures = int(consecutive_failures)

    if not password_valid:
        if effective_failures >= Config.REPEATED_FAILURE_THRESHOLD:
            score += Config.SCORE_REPEATED_FAILED_ATTEMPTS
            reasons.append(
                f"Repeated failed login attempts ({effective_failures}/5 consecutive failures)"
            )
            triggered_rules.append("REPEATED_FAILURES")
            suspicious_signal_count += 1
        elif effective_failures == 2:
            score += Config.SCORE_SECOND_FAILED_PASSWORD
            reasons.append("Multiple incorrect password attempts (2/5)")
            triggered_rules.append("FAILED_PASSWORD")
        else:
            score += Config.SCORE_SINGLE_FAILED_PASSWORD
            reasons.append("Incorrect username or password (1/5)")
            triggered_rules.append("FAILED_PASSWORD")
    elif effective_failures >= Config.REPEATED_FAILURE_THRESHOLD:
        score += Config.SCORE_REPEATED_FAILED_ATTEMPTS
        reasons.append(
            f"Login succeeded after {effective_failures} recent failed attempts"
        )
        triggered_rules.append("SUCCESS_AFTER_FAILURES")
        suspicious_signal_count += 1

    # 2 & 3. Unfamiliar IP and Unfamiliar Device checks (for existing accounts with recognized baseline)
    if user_id is not None:
        known_ip_count_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM ip_addresses WHERE user_id = ? AND is_trusted = 1",
            (user_id,),
        ).fetchone()
        has_trusted_ips = (known_ip_count_row["cnt"] if known_ip_count_row else 0) > 0

        if has_trusted_ips:
            matching_ip = conn.execute(
                """
                SELECT id, is_trusted FROM ip_addresses
                WHERE user_id = ? AND ip_address = ?
                """,
                (user_id, ip_address),
            ).fetchone()
            if matching_ip is None or matching_ip["is_trusted"] == 0:
                score += Config.SCORE_UNKNOWN_IP
                reasons.append(f"Unfamiliar IP address ({ip_address})")
                triggered_rules.append("UNKNOWN_IP")
                suspicious_signal_count += 1

        trusted_devices = conn.execute(
            """
            SELECT id, device_name, user_agent, device_fingerprint
            FROM device_info
            WHERE user_id = ? AND is_trusted = 1
            """,
            (user_id,),
        ).fetchall()

        if trusted_devices:
            matched_device = False
            for dev in trusted_devices:
                stored_fp = dev["device_fingerprint"] or ""
                if stored_fp:
                    if (
                        stored_fp == device_profile.device_fingerprint
                        or dev["user_agent"] == device_profile.user_agent
                    ):
                        matched_device = True
                        break
                else:
                    # Legacy seeded rows without device_fingerprint fall back to device_name + UA check
                    if dev["device_name"] == device_profile.device_name:
                        matched_device = True
                        break

            if not matched_device:
                score += Config.SCORE_UNKNOWN_DEVICE
                reasons.append(
                    f"Unfamiliar device ({device_profile.device_name}, {device_profile.device_type})"
                )
                triggered_rules.append("UNKNOWN_DEVICE")
                suspicious_signal_count += 1

    # 4. Unusual login time check
    is_unusual_time, time_reason = _is_unusual_time_for_user(
        conn, user_id=user_id, attempt_dt=attempt_dt
    )
    if is_unusual_time and time_reason:
        score += Config.SCORE_UNUSUAL_HOUR
        reasons.append(time_reason)
        triggered_rules.append("UNUSUAL_HOUR")
        suspicious_signal_count += 1

    # 5. Multiple suspicious signals escalation
    if suspicious_signal_count >= 2:
        score += Config.SCORE_MULTI_SIGNAL_BONUS
        reasons.append("Multiple simultaneous suspicious signals detected")
        triggered_rules.append("MULTIPLE_SIGNALS")

    risk_score = max(0, min(100, score))
    risk_level = get_risk_level(risk_score)
    is_suspicious = risk_score >= Config.MEDIUM_RISK_THRESHOLD

    if "REPEATED_FAILURES" in triggered_rules:
        alert_title = "Brute-Force / Repeated Failed Logins"
    elif "SUCCESS_AFTER_FAILURES" in triggered_rules:
        alert_title = "Successful Login After Brute-Force Burst"
    elif "MULTIPLE_SIGNALS" in triggered_rules:
        alert_title = "Multi-Factor Suspicious Login Detected"
    elif "UNKNOWN_IP" in triggered_rules:
        alert_title = "Login from Unfamiliar IP Address"
    elif "UNKNOWN_DEVICE" in triggered_rules:
        alert_title = "Login from Unfamiliar Device"
    elif "UNUSUAL_HOUR" in triggered_rules:
        alert_title = "Unusual Login Time Detected"
    else:
        alert_title = "Suspicious Login Activity"

    return DetectionResult(
        risk_score=risk_score,
        risk_level=risk_level,
        is_suspicious=is_suspicious,
        reasons=reasons,
        triggered_rules=triggered_rules,
        alert_title=alert_title,
    )
