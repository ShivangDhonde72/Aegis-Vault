"""Alert service — sends alerts FROM admin account TO user's email/phone."""
import os
import json
import smtplib
import socket
import threading
import time
import requests
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.image import MIMEImage

import alerts_config as cfg

_CAPTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captures")


def get_user_prefs():
    try:
        import vault_core as vc
        return {
            "email": (vc.get_setting("alert_email", "") or "").strip(),
            "phone": (vc.get_setting("alert_phone", "") or "").strip(),
            "ntfy_topic": (vc.get_setting("alert_ntfy_topic", "") or "").strip(),
            "email_enabled": vc.get_setting("alert_email_enabled", "0") == "1",
            "sms_enabled": vc.get_setting("alert_sms_enabled", "0") == "1",
            "push_enabled": vc.get_setting("alert_push_enabled", "0") == "1",
            "camera_enabled": vc.get_setting("alert_camera_enabled", "0") == "1",
            "location_enabled": vc.get_setting("alert_location_enabled", "1") == "1",
            "camera_dir": vc.get_setting("alert_camera_dir", _CAPTURES_DIR) or _CAPTURES_DIR,
        }
    except Exception as e:
        print(f"[ALERT] DB read error: {e}", flush=True)
        return {
            "email": "", "phone": "", "ntfy_topic": "",
            "email_enabled": False, "sms_enabled": False, "push_enabled": False,
            "camera_enabled": False, "location_enabled": True,
            "camera_dir": _CAPTURES_DIR,
        }


def get_location_info(ip):
    if not ip or ip in ("127.0.0.1", "localhost", "::1", "unknown"):
        return {
            "city": "Local Network", "region": "Test Environment",
            "country": "Local", "org": "Localhost",
            "maps_link": "", "note": "(localhost — no geolocation)"
        }
    private_prefixes = ("10.", "172.", "192.168.", "169.254.", "127.")
    if ip.startswith(private_prefixes):
        return {
            "city": "Private Network", "region": "LAN",
            "country": "Local", "org": "Private IP",
            "maps_link": "", "note": f"({ip} is private)"
        }
    try:
        r = requests.get(f"https://ipapi.co/{ip}/json/", timeout=6)
        if r.status_code == 200:
            d = r.json()
            if d.get("latitude") and d.get("longitude"):
                return {"city": d.get("city", "?"), "region": d.get("region", "?"),
                        "country": d.get("country_name", "?"), "org": d.get("org", "?"),
                        "maps_link": f"https://www.google.com/maps?q={d.get('latitude')},{d.get('longitude')}"}
    except Exception:
        pass
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=6)
        if r.status_code == 200:
            d = r.json()
            if d.get("status") == "success":
                return {"city": d.get("city", "?"), "region": d.get("regionName", "?"),
                        "country": d.get("country", "?"), "org": d.get("isp", "?"),
                        "maps_link": f"https://www.google.com/maps?q={d.get('lat')},{d.get('lon')}"}
    except Exception:
        pass
    return {}


def build_alert_message(ip, ua, reason, prefs, has_photo=False):
    loc = get_location_info(ip) if prefs["location_enabled"] else {}
    lines = [
        f"🚨 {cfg.VAULT_NAME} — SECURITY ALERT", "",
        f"Reason:    {reason}",
        f"Time:      {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"IP:        {ip}",
        f"Device:    {ua[:100]}",
        f"Hostname:  {socket.gethostname()}",
    ]
    if loc:
        lines += ["", "📍 Location:",
                  f"   City:    {loc.get('city')}, {loc.get('region')}",
                  f"   Country: {loc.get('country')}",
                  f"   ISP:     {loc.get('org')}"]
        if loc.get("maps_link"):
            lines.append(f"   Maps:    {loc.get('maps_link')}")
    if has_photo:
        lines += ["", "📷 Photo of the person is attached to this email."]
    lines += ["", "---",
              "This alert was sent because someone entered your Duress/",
              f"Panic password on {cfg.VAULT_NAME}.", "",
              "If this was YOU, no action needed.",
              f"If this was NOT you, contact support: {cfg.SUPPORT_EMAIL}", "",
              f"— {cfg.VAULT_NAME} Security Team"]
    return "\n".join(lines)


# ============================================================
# EMAIL
# ============================================================
def _build_email_message(from_email, from_name, to_email, subject, body, photo_path=None):
    msg = MIMEMultipart()
    msg["From"] = f"{from_name} <{from_email}>"
    msg["To"] = to_email
    msg["Subject"] = f"{cfg.EMAIL_SUBJECT_PREFIX} {subject}"
    msg.attach(MIMEText(body, "plain"))
    if photo_path and os.path.exists(photo_path):
        try:
            with open(photo_path, "rb") as f:
                img_data = f.read()
            img = MIMEImage(img_data, _subtype="jpeg")
            img.add_header("Content-Disposition", "attachment",
                           filename=os.path.basename(photo_path))
            msg.attach(img)
        except Exception as e:
            print(f"[ALERT] Photo attach error: {e}", flush=True)
    return msg


def _send_email_sendgrid(subject, body, to_email, photo_path=None):
    if not cfg.SENDGRID_API_KEY:
        return False, "SendGrid API key not configured"
    try:
        import base64
        payload = {
            "personalizations": [{"to": [{"email": to_email}]}],
            "from": {"email": cfg.SENDGRID_FROM_EMAIL, "name": cfg.SENDGRID_FROM_NAME},
            "subject": f"{cfg.EMAIL_SUBJECT_PREFIX} {subject}",
            "content": [{"type": "text/plain", "value": body}],
        }
        if photo_path and os.path.exists(photo_path):
            with open(photo_path, "rb") as f:
                data = f.read()
            payload["attachments"] = [{
                "content": base64.b64encode(data).decode(),
                "filename": os.path.basename(photo_path),
                "type": "image/jpeg", "disposition": "attachment",
            }]
        r = requests.post("https://api.sendgrid.com/v3/mail/send",
            headers={"Authorization": f"Bearer {cfg.SENDGRID_API_KEY}",
                     "Content-Type": "application/json"},
            json=payload, timeout=20)
        if r.status_code in (200, 201, 202):
            return True, f"sent to {to_email}"
        return False, f"SendGrid error: {r.status_code}"
    except Exception as e:
        return False, str(e)


def _send_email_smtp(subject, body, to_email, photo_path=None):
    if not cfg.SMTP_USERNAME or not cfg.SMTP_PASSWORD:
        return False, "SMTP credentials missing"
    try:
        msg = _build_email_message(cfg.EMAIL_FROM, cfg.EMAIL_FROM_NAME,
                                    to_email, subject, body, photo_path)
        if cfg.SMTP_USE_TLS:
            s = smtplib.SMTP(cfg.SMTP_HOST, cfg.SMTP_PORT, timeout=20)
            s.starttls()
        else:
            s = smtplib.SMTP_SSL(cfg.SMTP_HOST, cfg.SMTP_PORT, timeout=20)
        s.login(cfg.SMTP_USERNAME, cfg.SMTP_PASSWORD)
        s.send_message(msg)
        s.quit()
        return True, f"sent to {to_email}"
    except Exception as e:
        return False, str(e)


def _send_email_gmail(subject, body, to_email, photo_path=None):
    if not cfg.GMAIL_FROM_EMAIL or not cfg.GMAIL_APP_PASSWORD:
        return False, "Gmail credentials missing"
    msg = _build_email_message(cfg.GMAIL_FROM_EMAIL, cfg.EMAIL_FROM_NAME,
                                to_email, subject, body, photo_path)
    pwd = cfg.GMAIL_APP_PASSWORD.replace(" ", "").strip()
    try:
        s = smtplib.SMTP("smtp.gmail.com", 587, timeout=25)
        s.ehlo()
        s.starttls()
        s.ehlo()
        s.login(cfg.GMAIL_FROM_EMAIL, pwd)
        s.send_message(msg)
        s.quit()
        return True, f"sent to {to_email} (via 587)"
    except smtplib.SMTPAuthenticationError as e:
        return False, f"Auth failed: {e}"
    except Exception as e_587:
        err_587 = str(e_587)
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=25) as s:
            s.login(cfg.GMAIL_FROM_EMAIL, pwd)
            s.send_message(msg)
        return True, f"sent to {to_email} (via 465)"
    except smtplib.SMTPAuthenticationError as e:
        return False, f"Auth failed: {e}"
    except Exception as e_465:
        return False, f"Both failed: 587='{err_587}' | 465='{e_465}'"


def send_email(subject, body, to_email, photo_path=None):
    if not to_email:
        return False, "no recipient"
    provider = cfg.EMAIL_PROVIDER.lower()
    if provider == "sendgrid":
        return _send_email_sendgrid(subject, body, to_email, photo_path)
    elif provider == "smtp":
        return _send_email_smtp(subject, body, to_email, photo_path)
    elif provider == "gmail":
        return _send_email_gmail(subject, body, to_email, photo_path)
    return False, f"unknown provider: {provider}"


def send_sms(body, to_phone):
    if not to_phone: return False, "no phone"
    if not cfg.TWILIO_ENABLED: return False, "SMS disabled by admin"
    if not cfg.TWILIO_ACCOUNT_SID or not cfg.TWILIO_AUTH_TOKEN:
        return False, "Twilio not configured"
    try:
        from twilio.rest import Client
        Client(cfg.TWILIO_ACCOUNT_SID, cfg.TWILIO_AUTH_TOKEN).messages.create(
            body=body[:1500], from_=cfg.TWILIO_FROM_NUMBER, to=to_phone)
        return True, f"sent to {to_phone}"
    except Exception as e:
        return False, str(e)


def send_push(title, body, topic, photo_path=None):
    if not topic: return False, "no topic"
    try:
        headers = {"Title": title, "Priority": "urgent",
                   "Tags": "warning,rotating_light"}
        r = requests.post(f"{cfg.NTFY_SERVER}/{topic}", data=body.encode(),
                          headers=headers, timeout=10)
        return (r.status_code == 200), f"status {r.status_code}"
    except Exception as e:
        return False, str(e)


# ============================================================
# CAMERA — robust capture
# ============================================================
def capture_camera(save_dir=None):
    """Returns (path_or_None, error_message_or_None)."""
    save_dir = save_dir or _CAPTURES_DIR

    try:
        import cv2
    except ImportError:
        return None, "opencv-python not installed. Run: pip install opencv-python"

    try:
        os.makedirs(save_dir, exist_ok=True)
    except Exception as e:
        return None, f"cannot create save dir '{save_dir}': {e}"

    backends = [cv2.CAP_DSHOW, cv2.CAP_MSMF, cv2.CAP_ANY] if os.name == "nt" else [cv2.CAP_ANY]
    indices = [0, 1, 2]
    errors = []

    for idx in indices:
        for backend in backends:
            cap = None
            try:
                cap = cv2.VideoCapture(idx, backend)
                if not cap.isOpened():
                    errors.append(f"cam{idx}/be{backend}: open failed")
                    cap.release()
                    continue

                start = time.time()
                frames_ok = 0
                while frames_ok < 30 and (time.time() - start) < 2.0:
                    ret, _ = cap.read()
                    if ret:
                        frames_ok += 1

                ret, frame = cap.read()
                cap.release()

                if not ret or frame is None:
                    errors.append(f"cam{idx}/be{backend}: frame read failed")
                    continue

                fn = f"attacker_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jpg"
                fp = os.path.join(save_dir, fn)
                if not cv2.imwrite(fp, frame):
                    errors.append(f"cam{idx}/be{backend}: imwrite failed")
                    continue

                print(f"[CAMERA] ✅ Captured via index={idx} backend={backend} → {fp}",
                      flush=True)
                return fp, None

            except Exception as e:
                errors.append(f"cam{idx}/be{backend}: exception: {e}")
                if cap:
                    try: cap.release()
                    except Exception: pass

    summary = " | ".join(errors[-4:]) if errors else "no camera found"
    return None, f"all attempts failed: {summary}"


def test_camera():
    """Standalone diagnostic — returns dict for reporting."""
    result = {"opencv": None, "capture": None, "captured_path": None, "error": None}
    try:
        import cv2
        result["opencv"] = cv2.__version__
    except ImportError:
        result["error"] = "opencv-python not installed"
        return result
    path, err = capture_camera()
    if path:
        result["capture"] = "success"
        result["captured_path"] = path
    else:
        result["capture"] = "failed"
        result["error"] = err
    return result


# ============================================================
# PANIC ALERTS
# ============================================================
def trigger_panic_alerts(ip, ua, reason="PANIC_PASSWORD_USED"):
    def _worker():
        p = get_user_prefs()
        results = {}
        print(f"\n{'='*60}", flush=True)
        print(f"[ALERT] {datetime.now()} — Trigger: {reason}", flush=True)
        print(f"        USER EMAIL: {p['email']} (enabled: {p['email_enabled']})", flush=True)
        print(f"        CAMERA    : {p['camera_enabled']} (dir: {p['camera_dir']})", flush=True)
        print(f"        PROVIDER  : {cfg.EMAIL_PROVIDER}", flush=True)
        print(f"{'='*60}", flush=True)

        photo_path = None
        if p["camera_enabled"]:
            photo_path, cam_err = capture_camera(p["camera_dir"])
            if photo_path:
                results["camera"] = (True, photo_path)
                print(f"[ALERT] Photo captured: {photo_path}", flush=True)
            else:
                results["camera"] = (False, cam_err)
                print(f"[ALERT] Camera FAILED: {cam_err}", flush=True)
        else:
            results["camera"] = (False, "disabled in settings")

        body = build_alert_message(ip, ua, reason, p, has_photo=bool(photo_path))
        short = f"🚨 Panic login at {datetime.now().strftime('%H:%M:%S')} from {ip}"

        if p["location_enabled"]:
            results["location"] = (True, "included in body")

        if p["email_enabled"] and p["email"]:
            results["email"] = send_email("Panic Login Detected", body, p["email"], photo_path)
        else:
            results["email"] = (False, "disabled or no email")

        if p["sms_enabled"] and p["phone"]:
            results["sms"] = send_sms(short, p["phone"])
        else:
            results["sms"] = (False, "disabled or no phone")

        if p["push_enabled"] and p["ntfy_topic"]:
            results["push"] = send_push("🚨 Panic Login", short + "\n\n" + body, p["ntfy_topic"])
        else:
            results["push"] = (False, "disabled or no topic")

        print(f"\n[ALERT RESULT] {datetime.now()}", flush=True)
        for k, v in results.items():
            icon = "✅" if v[0] else "❌"
            print(f"   {icon} {k:10} → {v[1]}", flush=True)
        print(f"{'='*60}\n", flush=True)

    threading.Thread(target=_worker, daemon=True).start()


# ============================================================
# WRONG PASSWORD ALERT
# ============================================================
def trigger_wrong_password_alert(ip, ua, attempt_count, lockout_seconds):
    def _worker():
        p = get_user_prefs()
        results = {}

        if lockout_seconds < 60:
            lockout_str = f"{lockout_seconds} seconds"
        elif lockout_seconds < 3600:
            lockout_str = f"{lockout_seconds // 60} minutes"
        else:
            lockout_str = f"{lockout_seconds // 3600} hours"

        print(f"\n{'='*60}", flush=True)
        print(f"[WRONG PASSWORD] {datetime.now()} — Attempt #{attempt_count}", flush=True)
        print(f"        Lockout: {lockout_str} | IP: {ip}", flush=True)
        print(f"{'='*60}", flush=True)

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        loc = {}
        if attempt_count >= 3 and p["location_enabled"]:
            loc = get_location_info(ip)

        lines = [
            f"⚠️ {cfg.VAULT_NAME} — FAILED LOGIN ALERT", "",
            "Someone entered a WRONG password on your vault.", "",
            f"Attempt #:   {attempt_count}",
            f"Time:        {timestamp}",
            f"IP:          {ip}",
            f"Device:      {ua[:100]}",
            f"Hostname:    {socket.gethostname()}", "",
            f"🔒 Lockout:   {lockout_str}",
        ]
        if loc:
            lines += ["", "📍 Location:",
                      f"   City:    {loc.get('city')}, {loc.get('region')}",
                      f"   Country: {loc.get('country')}",
                      f"   ISP:     {loc.get('org')}"]
            if loc.get("maps_link"):
                lines.append(f"   Maps:    {loc.get('maps_link')}")
        if attempt_count >= 5:
            lines += ["", "🚨🚨 HIGH ALERT 🚨🚨",
                      "Multiple wrong attempts detected!",
                      "This could be a BRUTE FORCE ATTACK on your vault.",
                      "Consider changing your master password immediately."]
        elif attempt_count >= 3:
            lines += ["", "⚠️ Multiple wrong attempts detected.",
                      "If this was not you, consider changing your password."]
        lines += ["", "---",
                  f"If this was YOU: wait {lockout_str} and try again.",
                  "If this was NOT you: someone is trying to break in!",
                  "", f"— {cfg.VAULT_NAME} Security Team"]

        body = "\n".join(lines)
        short = f"⚠️ Wrong password attempt #{attempt_count} from {ip}"

        if p["email_enabled"] and p["email"]:
            results["email"] = send_email("Failed Login Attempt", body, p["email"])
        else:
            results["email"] = (False, "disabled or no email")

        if p["push_enabled"] and p["ntfy_topic"]:
            results["push"] = send_push("⚠️ Vault Security Alert", short + "\n\n" + body, p["ntfy_topic"])
        else:
            results["push"] = (False, "disabled or no topic")

        print(f"\n[WRONG PW RESULT] {datetime.now()}", flush=True)
        for k, v in results.items():
            icon = "✅" if v[0] else "❌"
            print(f"   {icon} {k:10} → {v[1]}", flush=True)
        print(f"{'='*60}\n", flush=True)

    threading.Thread(target=_worker, daemon=True).start()