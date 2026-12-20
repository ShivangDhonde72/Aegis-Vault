"""Aegis Vault — Flask app (Fixed Absolute Session Timer + All Features)"""
import io, json, re, secrets, os
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, send_file, jsonify)
from markupsafe import Markup
import qrcode

import vault_core as vc
import alerts as alerts_module
import alerts_config as cfg

app = Flask(__name__)

# ---- Persistent secret key ----
_SECRET_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".aegis_secret")
def _load_or_create_secret():
    if os.path.exists(_SECRET_PATH):
        with open(_SECRET_PATH, "rb") as f: return f.read()
    s = secrets.token_bytes(32)
    with open(_SECRET_PATH, "wb") as f: f.write(s)
    try: os.chmod(_SECRET_PATH, 0o600)
    except Exception: pass
    return s
app.secret_key = _load_or_create_secret()
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100 MB

vc.init_db()

AUTH_SESSIONS = {}
PANIC_MODE_SESSIONS = set()
TOTP_PENDING = {}
SETUP_PENDING = {}
SECRET_UNLOCK_TIMEOUT = 300

# ============================================================
# FAKE DECOY DATA (For Panic Mode)
# ============================================================
DECOY_RECORDS = [
    {"type": "Login", "rtype": "login", "id": 9991, "summary": "netflix.com | family_mail@gmail.com", "fav": False},
    {"type": "Login", "rtype": "login", "id": 9992, "summary": "facebook.com | old_account_2004", "fav": True},
    {"type": "Credit Card", "rtype": "credit_card", "id": 9993, "summary": "Visa ****4921 | John Doe", "fav": False},
    {"type": "Bank", "rtype": "bank", "id": 9994, "summary": "HDFC Bank | Savings Account", "fav": False},
    {"type": "Note", "rtype": "note", "id": 9995, "summary": "WiFi Password - Home", "fav": False},
]
DECOY_COUNTS = {"credit_cards": 1, "aadhar_cards": 0, "logins": 2, "bank_accounts": 1, "secure_notes": 1, "personal_documents": 0, "favorites": 1, "total": 5}

# ============================================================
# HELPERS
# ============================================================
def detect_card_type(number):
    num = "".join(c for c in number if c.isdigit())
    if not num: return "Unknown"
    if re.match(r"^(60|65|81|82|508|353|356)", num): return "RuPay"
    if num.startswith("4"): return "Visa"
    if re.match(r"^5[1-5]", num): return "MasterCard"
    if len(num) >= 4:
        try:
            first4 = int(num[:4])
            if 2221 <= first4 <= 2720: return "MasterCard"
        except ValueError: pass
    if re.match(r"^3[47]", num): return "American Express"
    if re.match(r"^6011", num) or re.match(r"^64[4-9]", num): return "Discover"
    if re.match(r"^35", num): return "JCB"
    if re.match(r"^3[068]", num): return "Diners Club"
    return "Unknown"

def _new_session(master_key=None):
    sid = secrets.token_hex(32)
    timeout = int(vc.get_setting("session_timeout", vc.SESSION_TIMEOUT))
    now = datetime.now()
    AUTH_SESSIONS[sid] = {
        "fernet_key": master_key,
        "login_at": now,
        "expires_at": now + timedelta(seconds=timeout),
    }
    return sid

def _session_remaining(sid):
    sess = AUTH_SESSIONS.get(sid)
    if not sess:
        return 0
    timeout = int(vc.get_setting("session_timeout", vc.SESSION_TIMEOUT))
    if "expires_at" not in sess:
        base = sess.get("login_at") or sess.get("last") or datetime.now()
        sess["expires_at"] = base + timedelta(seconds=timeout)
    rem = int((sess["expires_at"] - datetime.now()).total_seconds())
    return max(0, rem)

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        sid = session.get("sid")
        if not sid or sid not in AUTH_SESSIONS:
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "not_authenticated"}), 401
            flash("Please login first.", "warning")
            return redirect(url_for("login"))

        # ABSOLUTE TIMEOUT: never reset on clicks/navigation/tab change
        remaining = _session_remaining(sid)
        if remaining <= 0:
            AUTH_SESSIONS.pop(sid, None)
            PANIC_MODE_SESSIONS.discard(sid)
            session.pop("sid", None)
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "session_expired", "remaining": 0}), 401
            flash("Session expired. Please login again.", "warning")
            return redirect(url_for("login"))

        key = AUTH_SESSIONS[sid].get("fernet_key")
        if key: vc.set_fernet_key(key)
        return f(*args, **kwargs)
    return wrapper

def is_panic_session(): return session.get("sid") in PANIC_MODE_SESSIONS

def secret_unlocked():
    if not session.get("secret_unlocked"): return False
    unlocked_at = session.get("secret_unlocked_at")
    if not unlocked_at: return False
    try:
        elapsed = (datetime.now() - datetime.fromisoformat(unlocked_at)).total_seconds()
        if elapsed > SECRET_UNLOCK_TIMEOUT:
            session.pop("secret_unlocked", None)
            session.pop("secret_unlocked_at", None)
            return False
        return True
    except Exception: return False

def _fetch_secret_safe(table, rid):
    rec = vc.fetch_one(table, rid)
    if rec and rec.get("is_secret") == 1 and not secret_unlocked(): return None
    return rec

@app.context_processor
def inject_globals():
    try:
        alert_status = {
            "email": vc.get_setting("alert_email_enabled", "0") == "1" and bool(vc.get_setting("alert_email", "")),
            "sms":   vc.get_setting("alert_sms_enabled", "0") == "1" and bool(vc.get_setting("alert_phone", "")),
            "push":  vc.get_setting("alert_push_enabled", "0") == "1" and bool(vc.get_setting("alert_ntfy_topic", "")),
            "camera": vc.get_setting("alert_camera_enabled", "0") == "1",
            "location": vc.get_setting("alert_location_enabled", "1") == "1",
        }
    except Exception:
        alert_status = {"email": False, "sms": False, "push": False, "camera": False, "location": True}
    return {
        "totp_pending": session.get("totp_pending", False),
        "is_logged_in": "sid" in session and session.get("sid") in AUTH_SESSIONS,
        "alert_status": alert_status,
        "vault_name": cfg.VAULT_NAME,
        "secret_active": secret_unlocked(),
        "has_secret_code": vc.has_secret_code(),
    }

# ============================================================
# SESSION API (Read-only status, NO reset)
# ============================================================
@app.route("/api/session/status")
@login_required
def session_status():
    sid = session.get("sid")
    timeout = int(vc.get_setting("session_timeout", vc.SESSION_TIMEOUT))
    remaining = _session_remaining(sid)
    sess = AUTH_SESSIONS.get(sid, {})
    return jsonify({
        "ok": True,
        "remaining": remaining,
        "timeout": timeout,
        "expires_at": sess.get("expires_at").isoformat() if sess.get("expires_at") else None,
    })

@app.route("/api/session/ping", methods=["POST"])
@login_required
def session_ping():
    # Does NOT extend session. Only returns current remaining time.
    sid = session.get("sid")
    timeout = int(vc.get_setting("session_timeout", vc.SESSION_TIMEOUT))
    return jsonify({
        "ok": True,
        "remaining": _session_remaining(sid),
        "timeout": timeout,
    })

# ============================================================
# SETUP & AUTHENTICATION
# ============================================================
@app.route("/")
def index():
    if not vc.master_exists(): return redirect(url_for("setup"))
    if "sid" in session and session.get("sid") in AUTH_SESSIONS: return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/setup", methods=["GET", "POST"])
def setup():
    if vc.master_exists(): return redirect(url_for("login"))
    if request.method == "POST":
        pwd1, pwd2 = request.form.get("password", ""), request.form.get("confirm", "")
        if len(pwd1) < 8 or pwd1 != pwd2:
            flash("Passwords invalid or don't match.", "danger"); return redirect(url_for("setup"))
        panic = request.form.get("panic_password", "").strip() or None
        alert_email = request.form.get("alert_email", "").strip()
        camera_enabled = "1" if request.form.get("camera_enabled") else "0"

        recovery_key, totp_secret = vc.create_master(pwd1, panic)
        vc.set_setting("alert_email", alert_email)
        vc.set_setting("alert_email_enabled", "1" if alert_email else "0")
        vc.set_setting("alert_camera_enabled", camera_enabled)
        vc.update_dms(last_login_time=datetime.now().isoformat(), enabled=False)

        uri = vc.get_totp_uri(totp_secret)
        img = qrcode.make(uri)
        buf = io.BytesIO(); img.save(buf, format="PNG"); buf.seek(0)

        token = secrets.token_hex(16)
        SETUP_PENDING[token] = {"qr": buf.getvalue(), "secret": totp_secret, "recovery": recovery_key}
        session["setup_token"] = token
        return redirect(url_for("setup_show"))
    return render_template("setup.html")

@app.route("/setup/show")
def setup_show():
    pending = SETUP_PENDING.get(session.get("setup_token"))
    if not pending: return redirect(url_for("setup"))
    return render_template("setup.html", show_credentials=True, secret=pending["secret"], recovery=pending["recovery"], shares=[])

@app.route("/setup/qr.png")
def setup_qr_image():
    pending = SETUP_PENDING.get(session.get("setup_token"))
    if not pending: return "", 404
    return send_file(io.BytesIO(pending["qr"]), mimetype="image/png")

@app.route("/setup/done")
def setup_done():
    token = session.pop("setup_token", None)
    if token: SETUP_PENDING.pop(token, None)
    flash("Master password created. Please login.", "success")
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    locked = vc.is_locked()
    if locked: return render_template("login.html", locked=locked)

    if request.method == "POST":
        pwd = request.form.get("password", "")
        ip, ua = request.remote_addr or "unknown", request.headers.get("User-Agent", "")[:200]

        if vc.check_panic_password(pwd):
            vc.log_threat(ip, ua, "PANIC_PASSWORD_USED")
            try: alerts_module.trigger_panic_alerts(ip, ua, "PANIC_PASSWORD_USED")
            except Exception: pass
            sid = _new_session(None)
            PANIC_MODE_SESSIONS.add(sid)
            session["sid"] = sid
            vc.log_action("PANIC_LOGIN", f"IP: {ip}")
            return redirect(url_for("dashboard"))

        info = vc.verify_password(pwd)
        if info is None:
            count, lockout = vc.record_failed_attempt()
            vc.log_threat(ip, ua, f"WRONG_PASSWORD#{count}")
            try: alerts_module.trigger_wrong_password_alert(ip, ua, count, lockout)
            except Exception: pass
            flash(f"❌ Wrong password. Attempt #{count}.", "danger")
            return redirect(url_for("login"))

        if info.get("needs_migration"):
            ok, msg = vc.migrate_vault(pwd)
            if not ok: flash(f"Migration failed: {msg}", "danger"); return redirect(url_for("login"))
            info = vc.verify_password(pwd)

        vc.update_dms(last_login_time=datetime.now().isoformat())
        vc.check_dead_mans_switch()

        if info["twofa_enabled"] and info["totp_secret"]:
            token = secrets.token_hex(16)
            TOTP_PENDING[token] = {"pwd": pwd, "expires": datetime.now() + timedelta(minutes=5)}
            session["totp_token"], session["totp_pending"] = token, True
            return redirect(url_for("totp"))

        _finish_login(info["master_key"])
        return redirect(url_for("dashboard"))
    return render_template("login.html")

@app.route("/recover", methods=["GET", "POST"])
def recover():
    if request.method == "POST":
        r_key = request.form.get("recovery_key", "").strip()
        new_pwd, confirm = request.form.get("new_password", ""), request.form.get("confirm", "")
        if not r_key or len(new_pwd) < 8 or new_pwd != confirm:
            flash("Invalid input. Check fields.", "danger"); return redirect(url_for("recover"))

        success, msg = vc.reset_with_recovery_key(r_key, new_pwd)
        if success:
            vc.reset_attempts(); vc.log_action("PASSWORD_RECOVERED", "via recovery key")
            flash("✅ " + msg + ". Please login.", "success"); return redirect(url_for("login"))
        flash("❌ " + msg, "danger"); return redirect(url_for("recover"))
    return render_template("recover.html")

@app.route("/totp", methods=["GET", "POST"])
def totp():
    token = session.get("totp_token")
    pending = TOTP_PENDING.get(token)
    if not pending or pending["expires"] < datetime.now(): return redirect(url_for("login"))
    if request.method == "POST":
        info = vc.verify_password(pending["pwd"])
        if info and vc.verify_totp(info["totp_secret"], request.form.get("code", "")):
            TOTP_PENDING.pop(token, None)
            _finish_login(info["master_key"])
            return redirect(url_for("dashboard"))
        flash("Invalid TOTP code.", "danger")
    return render_template("totp.html")

def _finish_login(master_key):
    session.clear()
    sid = _new_session(master_key)
    session["sid"] = sid
    vc.reset_attempts()
    vc.log_action("LOGIN", "success")

@app.route("/logout")
def logout():
    sid = session.pop("sid", None)
    if sid:
        AUTH_SESSIONS.pop(sid, None)
        PANIC_MODE_SESSIONS.discard(sid)
    vc.clear_fernet_key()
    flash("Logged out.", "info")
    return redirect(url_for("login"))

# ============================================================
# DASHBOARD & RECORDS
# ============================================================
@app.route("/dashboard")
@login_required
def dashboard():
    sid = session.get("sid")
    remaining = _session_remaining(sid)

    if is_panic_session():
        return render_template("dashboard.html", counts=DECOY_COUNTS, analytics={"score": 45, "strong": 1, "medium": 1, "old": 0}, activity=[("LOGIN", "success", datetime.now().isoformat(), "hash")], weekly={}, remaining=remaining, chain_ok=True, bad_block=None, threat_count=0)

    data = {"credit_cards": vc.fetch_credit_cards(), "aadhar_cards": vc.fetch_aadhar_cards(), "logins": vc.fetch_logins(), "bank_accounts": vc.fetch_bank_accounts(), "secure_notes": vc.fetch_secure_notes(), "personal_documents": vc.fetch_personal_documents()}
    counts = {k: len(v) for k, v in data.items()}
    counts["favorites"] = len(vc.get_favorites())
    counts["total"] = sum(counts[k] for k in data.keys())

    return render_template("dashboard.html", counts=counts, analytics=vc.compute_security_score(), activity=vc.get_recent_activity(8), weekly=vc.get_weekly_activity(), remaining=remaining, chain_ok=vc.verify_audit_chain()[0], bad_block=None, threat_count=vc.get_threat_count_24h(), recent_threats=vc.get_recent_threats(5))

@app.route("/records")
@login_required
def records():
    if is_panic_session(): return render_template("records.html", entries=DECOY_RECORDS)

    entries = []
    for c in vc.fetch_credit_cards(): entries.append({"type": "Credit Card", "rtype": "credit_card", "id": c["id"], "summary": f"{c.get('card_type')} ****{c['last_four']}", "fav": vc.is_favorite("credit_card", c["id"])})
    for a in vc.fetch_aadhar_cards(): entries.append({"type": "Aadhaar", "rtype": "aadhar", "id": a["id"], "summary": f"{a.get('masked_aadhar')}", "fav": vc.is_favorite("aadhar", a["id"])})
    for l in vc.fetch_logins(): entries.append({"type": "Login", "rtype": "login", "id": l["id"], "summary": f"{vc.decrypt(l['service_enc'])} | {vc.decrypt(l['username_enc'])}", "fav": vc.is_favorite("login", l["id"])})
    for b in vc.fetch_bank_accounts(): entries.append({"type": "Bank", "rtype": "bank", "id": b["id"], "summary": f"{vc.decrypt(b['bank_name_enc'])}", "fav": vc.is_favorite("bank_account", b["id"])})
    for n in vc.fetch_secure_notes(): entries.append({"type": "Note", "rtype": "note", "id": n["id"], "summary": vc.decrypt(n["title_enc"]), "fav": vc.is_favorite("secure_note", n["id"])})
    for d in vc.fetch_personal_documents(): entries.append({"type": "Document", "rtype": "document", "id": d["id"], "summary": f"{vc.decrypt(d['doc_type_enc'])}", "fav": vc.is_favorite("personal_document", d["id"])})
    return render_template("records.html", entries=entries)

RECORD_TYPES = {"credit_card": "credit_cards", "aadhar": "aadhar_cards", "login": "login_details", "bank": "bank_accounts", "note": "secure_notes", "document": "personal_documents"}

@app.route("/record/<rtype>/<int:rid>")
@login_required
def record_detail(rtype, rid):
    if is_panic_session(): return redirect(url_for("records"))
    rec = _fetch_secret_safe(RECORD_TYPES.get(rtype), rid)
    if not rec: flash("Record not found.", "danger"); return redirect(url_for("records"))

    fields = []
    if rtype == "credit_card": fields = [("Card Type", rec.get("card_type")), ("Card Number", vc.get_card_number(rec["token"])), ("Cardholder", vc.decrypt(rec["cardholder_enc"])), ("Expiry", vc.decrypt(rec["expiry_enc"])), ("CVV", vc.decrypt(rec["cvv_enc"])), ("Created", rec.get("created_at"))]
    elif rtype == "aadhar": fields = [("Aadhaar Number", vc.get_aadhar_number(rec["aadhar_token"])), ("Masked", rec.get("masked_aadhar")), ("Name", vc.decrypt(rec["name_enc"])), ("DOB", vc.decrypt(rec["dob_enc"])), ("Address", vc.decrypt(rec["address_enc"])), ("Created", rec.get("created_at"))]
    elif rtype == "login": fields = [("Service", vc.decrypt(rec["service_enc"])), ("Username", vc.decrypt(rec["username_enc"])), ("Password", vc.decrypt(rec["password_enc"])), ("Website", vc.decrypt(rec.get("website_enc", ""))), ("Tags", vc.decrypt(rec.get("tags_enc", ""))), ("Notes", vc.decrypt(rec["notes_enc"])), ("Created", rec.get("created_at"))]
    elif rtype == "bank": fields = [("Bank Name", vc.decrypt(rec["bank_name_enc"])), ("Account Holder", vc.decrypt(rec["account_holder_enc"])), ("Account Number", vc.decrypt(rec["account_number_enc"])), ("IFSC", vc.decrypt(rec["ifsc_enc"])), ("Branch", vc.decrypt(rec["branch_enc"])), ("Notes", vc.decrypt(rec["notes_enc"])), ("Created", rec.get("created_at"))]
    elif rtype == "note": fields = [("Title", vc.decrypt(rec["title_enc"])), ("Content", vc.decrypt(rec["content_enc"])), ("Category", vc.decrypt(rec["category_enc"])), ("Created", rec.get("created_at"))]
    elif rtype == "document": fields = [("Document Type", vc.decrypt(rec["doc_type_enc"])), ("Document Number", vc.decrypt(rec["doc_number_enc"])), ("Name", vc.decrypt(rec["name_enc"])), ("Issue Date", vc.decrypt(rec["issue_date_enc"])), ("Expiry Date", vc.decrypt(rec["expiry_date_enc"])), ("Notes", vc.decrypt(rec["notes_enc"])), ("Created", rec.get("created_at"))]

    return render_template("detail.html", rtype=rtype, rid=rid, fields=fields, fav=vc.is_favorite(rtype, rid), history=vc.get_password_history(rid) if rtype=="login" else [], is_secret=rec.get("is_secret", 0))

@app.route("/add/<rtype>", methods=["GET", "POST"])
@login_required
def add_record(rtype):
    if is_panic_session(): return redirect(url_for("dashboard"))
    wants_secret = request.args.get("secret") == "1"
    if wants_secret and not secret_unlocked(): flash("Secret vault locked.", "warning"); return redirect(url_for("dashboard"))

    if request.method == "POST":
        f = request.form
        try:
            if rtype == "login": vc.add_login(f.get("service"), f.get("username"), f.get("password"), f.get("notes"), f.get("website"), f.get("tags"), wants_secret)
            elif rtype == "note": vc.add_secure_note(f.get("title"), f.get("content"), f.get("category"), wants_secret)
            elif rtype == "credit_card": vc.add_credit_card("".join(c for c in f.get("card_number", "") if c.isdigit()), f.get("cardholder"), f.get("expiry"), f.get("cvv"), detect_card_type(f.get("card_number", "")), wants_secret)
            elif rtype == "bank": vc.add_bank_account(f.get("bank_name"), f.get("holder"), f.get("account_number"), f.get("ifsc"), f.get("branch"), f.get("notes"), wants_secret)
            elif rtype == "aadhar": vc.add_aadhar(f.get("aadhar_number"), f.get("name"), f.get("dob"), f.get("address"), wants_secret)
            elif rtype == "document": vc.add_personal_document(f.get("doc_type"), f.get("doc_number"), f.get("name"), f.get("issue_date"), f.get("expiry_date"), f.get("notes"), wants_secret)
            flash("✅ Record added.", "success")
            return redirect(url_for("secret_vault") if wants_secret else url_for("records"))
        except Exception as e: flash(f"❌ Error: {e}", "danger")
    return render_template("form_add.html", rtype=rtype, is_secret_mode=wants_secret)

@app.route("/edit/<rtype>/<int:rid>", methods=["GET", "POST"])
@login_required
def edit_record(rtype, rid):
    if is_panic_session(): return redirect(url_for("records"))
    rec = _fetch_secret_safe(RECORD_TYPES.get(rtype), rid)
    if not rec: flash("Record not found.", "danger"); return redirect(url_for("records"))

    if request.method == "POST":
        f = request.form
        conn = vc.get_connection(); cur = conn.cursor()
        if rtype == "login":
            cur.execute("UPDATE login_details SET service_enc=?, username_enc=?, notes_enc=?, website_enc=?, tags_enc=? WHERE id=?", (vc.encrypt(f.get("service")), vc.encrypt(f.get("username")), vc.encrypt(f.get("notes")), vc.encrypt(f.get("website")), vc.encrypt(f.get("tags")), rid))
            if f.get("password"): vc.update_login_password(rid, f.get("password"))
        elif rtype == "note": cur.execute("UPDATE secure_notes SET title_enc=?, content_enc=?, category_enc=? WHERE id=?", (vc.encrypt(f.get("title")), vc.encrypt(f.get("content")), vc.encrypt(f.get("category")), rid))
        elif rtype == "credit_card": cur.execute("UPDATE credit_cards SET cardholder_enc=?, expiry_enc=?, cvv_enc=? WHERE id=?", (vc.encrypt(f.get("cardholder")), vc.encrypt(f.get("expiry")), vc.encrypt(f.get("cvv")), rid))
        elif rtype == "bank": cur.execute("UPDATE bank_accounts SET bank_name_enc=?, account_holder_enc=?, account_number_enc=?, ifsc_enc=?, branch_enc=?, notes_enc=? WHERE id=?", (vc.encrypt(f.get("bank_name")), vc.encrypt(f.get("holder")), vc.encrypt(f.get("account_number")), vc.encrypt(f.get("ifsc")), vc.encrypt(f.get("branch")), vc.encrypt(f.get("notes")), rid))
        elif rtype == "aadhar": cur.execute("UPDATE aadhar_cards SET name_enc=?, dob_enc=?, address_enc=? WHERE id=?", (vc.encrypt(f.get("name")), vc.encrypt(f.get("dob")), vc.encrypt(f.get("address")), rid))
        elif rtype == "document": cur.execute("UPDATE personal_documents SET doc_type_enc=?, doc_number_enc=?, name_enc=?, issue_date_enc=?, expiry_date_enc=?, notes_enc=? WHERE id=?", (vc.encrypt(f.get("doc_type")), vc.encrypt(f.get("doc_number")), vc.encrypt(f.get("name")), vc.encrypt(f.get("issue_date")), vc.encrypt(f.get("expiry_date")), vc.encrypt(f.get("notes")), rid))
        conn.commit(); conn.close()
        flash("✅ Updated.", "success")
        return redirect(url_for("secret_vault") if rec.get("is_secret") else url_for("record_detail", rtype=rtype, rid=rid))

    values = {}
    if rtype == "login": values = {"service": vc.decrypt(rec["service_enc"]), "username": vc.decrypt(rec["username_enc"]), "notes": vc.decrypt(rec["notes_enc"]), "website": vc.decrypt(rec.get("website_enc", "")), "tags": vc.decrypt(rec.get("tags_enc", ""))}
    elif rtype == "note": values = {"title": vc.decrypt(rec["title_enc"]), "content": vc.decrypt(rec["content_enc"]), "category": vc.decrypt(rec["category_enc"])}
    elif rtype == "credit_card": values = {"cardholder": vc.decrypt(rec["cardholder_enc"]), "expiry": vc.decrypt(rec["expiry_enc"]), "cvv": vc.decrypt(rec["cvv_enc"])}
    elif rtype == "bank": values = {"bank_name": vc.decrypt(rec["bank_name_enc"]), "holder": vc.decrypt(rec["account_holder_enc"]), "account_number": vc.decrypt(rec["account_number_enc"]), "ifsc": vc.decrypt(rec["ifsc_enc"]), "branch": vc.decrypt(rec["branch_enc"]), "notes": vc.decrypt(rec["notes_enc"])}
    elif rtype == "aadhar": values = {"name": vc.decrypt(rec["name_enc"]), "dob": vc.decrypt(rec["dob_enc"]), "address": vc.decrypt(rec["address_enc"])}
    elif rtype == "document": values = {"doc_type": vc.decrypt(rec["doc_type_enc"]), "doc_number": vc.decrypt(rec["doc_number_enc"]), "name": vc.decrypt(rec["name_enc"]), "issue_date": vc.decrypt(rec["issue_date_enc"]), "expiry_date": vc.decrypt(rec["expiry_date_enc"]), "notes": vc.decrypt(rec["notes_enc"])}
    return render_template("form_edit.html", rtype=rtype, rid=rid, values=values)

@app.route("/delete/<rtype>/<int:rid>", methods=["POST"])
@login_required
def delete_record(rtype, rid):
    if is_panic_session(): return redirect(url_for("records"))
    rec = _fetch_secret_safe(RECORD_TYPES.get(rtype), rid)
    if rec:
        vc.delete_record(RECORD_TYPES[rtype], rid)
        flash("🗑️ Deleted.", "success")
        return redirect(url_for("secret_vault") if rec.get("is_secret") else url_for("records"))
    return redirect(url_for("records"))

@app.route("/favorite/<rtype>/<int:rid>", methods=["POST"])
@login_required
def favorite(rtype, rid):
    if not is_panic_session(): vc.toggle_favorite(rtype, rid)
    return redirect(request.referrer or url_for("records"))

@app.route("/favorites")
@login_required
def favorites_view():
    if is_panic_session(): return render_template("records.html", entries=[r for r in DECOY_RECORDS if r["fav"]])
    return render_template("records.html", entries=[])

# ============================================================
# ADVANCED SECRET VAULT
# ============================================================
@app.route("/secret-vault")
@login_required
def secret_vault():
    if is_panic_session() or not secret_unlocked():
        flash("Secret vault is locked.", "warning")
        return redirect(url_for("dashboard"))

    seeds_raw = vc.fetch_crypto_seeds()
    seeds = []
    for s in seeds_raw:
        seeds.append({
            "id": s["id"],
            "wallet_name": vc.decrypt(s["wallet_name_enc"]),
            "created_at": s["created_at"]
        })

    files_raw = vc.fetch_secure_files()
    files = []
    for f in files_raw:
        files.append({
            "id": f["id"],
            "file_name": vc.decrypt(f["file_name_enc"]),
            "file_type": f["file_type"],
            "created_at": f["created_at"]
        })

    dms_enabled = vc.get_setting("dms_enabled", "0") == "1"
    dms_days = vc.get_setting("dms_days", "30")
    dms_msg = vc.decrypt(vc.get_setting("dms_msg_enc", ""))

    return render_template("secret_vault.html", seeds=seeds, files=files, dms_enabled=dms_enabled, dms_days=dms_days, dms_msg=dms_msg)

@app.route("/secret-lock", methods=["POST"])
@login_required
def secret_lock():
    session.pop("secret_unlocked", None)
    session.pop("secret_unlocked_at", None)
    return redirect(url_for("dashboard"))

@app.route("/x/secret-setup", methods=["POST"])
@login_required
def secret_setup_hidden():
    if is_panic_session(): return redirect(url_for("dashboard"))
    action = request.form.get("action", "set")
    if action == "clear":
        vc.clear_secret_code()
        flash("✅ Secret code removed.", "success")
    else:
        code = request.form.get("secret_code", "").strip()
        if len(code) >= 4 and code == request.form.get("confirm_secret", ""):
            vc.set_secret_code(code)
            flash("✅ Secret code set.", "success")
        else: flash("❌ Invalid code.", "danger")
    return redirect(url_for("dashboard"))

@app.route("/api/reveal-seed/<int:sid>")
@login_required
def api_reveal_seed(sid):
    if is_panic_session() or not secret_unlocked():
        return jsonify({"error": "Vault is locked"}), 403
    conn = vc.get_connection()
    row = conn.execute("SELECT seed_phrase_enc FROM crypto_seeds WHERE id = ?", (sid,)).fetchone()
    conn.close()
    if row:
        return jsonify({"phrase": vc.decrypt(row[0])})
    return jsonify({"error": "Not found"}), 404

@app.route("/api/qr-seed/<int:sid>")
@login_required
def api_qr_seed(sid):
    if is_panic_session() or not secret_unlocked(): return "Unauthorized", 403
    conn = vc.get_connection()
    row = conn.execute("SELECT seed_phrase_enc FROM crypto_seeds WHERE id = ?", (sid,)).fetchone()
    conn.close()
    if row:
        phrase = vc.decrypt(row[0])
        img = qrcode.make(phrase)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        buf.seek(0)
        return send_file(buf, mimetype="image/png")
    return "Not found", 404

@app.route("/add-seed", methods=["POST"])
@login_required
def add_seed():
    if not secret_unlocked(): return redirect(url_for("dashboard"))
    name = request.form.get("wallet_name", "").strip()
    phrase = request.form.get("seed_phrase", "").strip()
    if name and phrase:
        vc.add_crypto_seed(name, phrase)
        flash("✅ Crypto Seed encrypted and saved.", "success")
    return redirect(url_for("secret_vault"))

@app.route("/upload-file", methods=["POST"])
@login_required
def upload_file():
    if not secret_unlocked(): return redirect(url_for("dashboard"))
    f = request.files.get("secure_file")
    if f and f.filename:
        vc.add_secure_file(f.filename, f.read(), f.mimetype)
        flash("✅ Secure File encrypted and saved.", "success")
    return redirect(url_for("secret_vault"))

@app.route("/download-file/<int:fid>")
@login_required
def download_file(fid):
    if not secret_unlocked(): return redirect(url_for("dashboard"))
    data, filename, mime = vc.get_secure_file_data(fid)
    if data: return send_file(io.BytesIO(data), mimetype=mime or "application/octet-stream", as_attachment=True, download_name=filename)
    return "File not found", 404

@app.route("/setup-dms", methods=["POST"])
@login_required
def setup_dms():
    if not secret_unlocked(): return redirect(url_for("dashboard"))
    vc.update_dms(enabled=request.form.get("dms_enabled") == "1", days=int(request.form.get("dms_days", 30)), msg=request.form.get("dms_msg", ""))
    flash("✅ Dead Man's Switch configured.", "success")
    return redirect(url_for("secret_vault"))

# --- STEGANOGRAPHY & NUCLEAR WIPE ---
from stegano import lsb

@app.route("/secret-stegano", methods=["POST"])
@login_required
def secret_stegano():
    if not secret_unlocked(): return redirect(url_for("dashboard"))
    image_file = request.files.get("steg_image")
    secret_msg = request.form.get("steg_msg", "")

    if image_file and secret_msg:
        temp_path = os.path.join(os.path.dirname(__file__), "temp_steg.png")
        image_file.save(temp_path)
        try:
            secret_img = lsb.hide(temp_path, secret_msg)
            out_path = os.path.join(os.path.dirname(__file__), "secret_output.png")
            secret_img.save(out_path)
            return send_file(out_path, as_attachment=True, download_name="innocent_image.png")
        except Exception as e:
            flash(f"❌ Steganography failed: {e}", "danger")
        finally:
            if os.path.exists(temp_path): os.remove(temp_path)
    return redirect(url_for("secret_vault"))

@app.route("/secret-wipe", methods=["POST"])
@login_required
def secret_wipe():
    if not secret_unlocked(): return redirect(url_for("dashboard"))
    confirm_code = request.form.get("wipe_confirm", "")
    if confirm_code == "DELETE EVERYTHING":
        vc.clear_fernet_key()
        session.clear()
        try:
            conn = vc.sqlite3.connect(vc.DB_NAME)
            conn.close()
            os.remove(vc.DB_NAME)
            vc.init_db()
        except Exception as e:
            print(f"Wipe error: {e}")
        return "<h1 style='color:red; text-align:center; margin-top:20vh; font-family:monospace;'>💀 SYSTEM WIPED. ALL DATA DESTROYED.</h1>"
    flash("❌ Incorrect wipe code. Type exactly: DELETE EVERYTHING", "danger")
    return redirect(url_for("secret_vault"))

# --- BURN NOTES ---
@app.route("/create-burn-note", methods=["POST"])
@login_required
def create_burn_note():
    if not secret_unlocked(): return redirect(url_for("dashboard"))
    content = request.form.get("burn_content", "").strip()
    if content:
        note_id = vc.add_burn_note(content)
        burn_url = url_for('view_burn_note', note_id=note_id, _external=True)

        html_msg = Markup(f"""
        ✅ Burn Note Created! Send this link:<br><br>
        <input type='text' value='{burn_url}' readonly
               onclick='this.select();'
               style='width:100%; padding:12px; background:#000; color:#0f0; border:2px solid #a855f7; border-radius:8px; font-family:monospace; font-size:14px;'
               title='Click to select all'>
        """)
        flash(html_msg, "success")
    return redirect(url_for("secret_vault"))

@app.route("/burn/<note_id>")
def view_burn_note(note_id):
    content = vc.get_and_burn_note(note_id)
    if content:
        return f"""
        <body style="background:#050505; color:#0f0; font-family:monospace; padding:50px; text-align:center;">
            <h1 style="color:#ef4444; text-shadow: 0 0 10px #ef4444;">🔥 BURN AFTER READING</h1>
            <div style="background:#111; padding:20px; border:1px solid #333; margin-top:20px; text-align:left; max-width:800px; margin-left:auto; margin-right:auto;">
                <p style="color:#9aa8c4;">> Decrypted Payload:</p>
                <pre style="font-size:18px; white-space:pre-wrap;">{content}</pre>
            </div>
            <p style="color:#ef4444; margin-top:30px;">⚠️ This message has been permanently deleted from the database.</p>
            <script>window.onbeforeunload = function() {{ return "Message is gone forever."; }}</script>
        </body>
        """
    return "<body style='background:#050505; color:#ef4444; text-align:center; padding:50px; font-family:monospace;'><h1>❌ LINK EXPIRED OR ALREADY READ</h1></body>", 404

# ============================================================
# SEARCH
# ============================================================
@app.route("/search")
@login_required
def search():
    if is_panic_session(): return render_template("search.html", query="", results=[])
    q_raw = request.args.get("q", "").strip()

    if q_raw and vc.has_secret_code() and vc.check_secret_code(q_raw):
        session["secret_unlocked"], session["secret_unlocked_at"] = True, datetime.now().isoformat()
        vc.log_action("SECRET_VAULT_UNLOCKED", "")
        return redirect(url_for("secret_vault"))

    q = q_raw.lower()
    results = []
    if q:
        def _match(fields): return any(q in (f or "").lower() for f in fields)
        for c in vc.fetch_credit_cards():
            try:
                if _match([vc.decrypt(c["cardholder_enc"]), c["last_four"], c.get("card_type")]): results.append(("Credit Card", "credit_card", c["id"], f"{c.get('card_type')} ****{c['last_four']} | {vc.decrypt(c['cardholder_enc'])}"))
            except: pass
        for a in vc.fetch_aadhar_cards():
            try:
                if _match([vc.decrypt(a["name_enc"]), a.get("masked_aadhar")]): results.append(("Aadhaar", "aadhar", a["id"], f"{a.get('masked_aadhar')} | {vc.decrypt(a['name_enc'])}"))
            except: pass
        for l in vc.fetch_logins():
            try:
                if _match([vc.decrypt(l["service_enc"]), vc.decrypt(l["username_enc"]), vc.decrypt(l.get("website_enc", "")), vc.decrypt(l.get("tags_enc", ""))]): results.append(("Login", "login", l["id"], f"{vc.decrypt(l['service_enc'])} | {vc.decrypt(l['username_enc'])}"))
            except: pass
        for b in vc.fetch_bank_accounts():
            try:
                if _match([vc.decrypt(b["bank_name_enc"]), vc.decrypt(b["account_holder_enc"])]): results.append(("Bank", "bank", b["id"], f"{vc.decrypt(b['bank_name_enc'])} | {vc.decrypt(b['account_holder_enc'])}"))
            except: pass
        for n in vc.fetch_secure_notes():
            try:
                if _match([vc.decrypt(n["title_enc"]), vc.decrypt(n.get("category_enc", ""))]): results.append(("Note", "note", n["id"], vc.decrypt(n["title_enc"])))
            except: pass
        for d in vc.fetch_personal_documents():
            try:
                if _match([vc.decrypt(d["doc_type_enc"]), vc.decrypt(d["name_enc"])]): results.append(("Document", "document", d["id"], f"{vc.decrypt(d['doc_type_enc'])} | {vc.decrypt(d['name_enc'])}"))
            except: pass
    return render_template("search.html", query=q_raw, results=results)

# ============================================================
# TOOLS & SETTINGS & BACKUP
# ============================================================
@app.route("/tools")
@login_required
def tools():
    if is_panic_session(): return render_template("tools.html", analytics={"score": 0, "total": 0, "weak": 0, "medium": 0, "strong": 0, "duplicates": 0, "old": 0})
    return render_template("tools.html", analytics=vc.compute_security_score())

@app.route("/tools/statistics")
@login_required
def statistics():
    if is_panic_session(): return render_template("tools.html", statistics={"Credit Cards": 0, "Aadhaar Cards": 0, "Logins": 0, "Bank Accounts": 0, "Secure Notes": 0, "Personal Documents": 0, "Favorites": 0, "Total": 0}, analytics={})
    data = {"Credit Cards": len(vc.fetch_credit_cards()), "Aadhaar Cards": len(vc.fetch_aadhar_cards()), "Logins": len(vc.fetch_logins()), "Bank Accounts": len(vc.fetch_bank_accounts()), "Secure Notes": len(vc.fetch_secure_notes()), "Personal Documents": len(vc.fetch_personal_documents()), "Favorites": len(vc.get_favorites())}
    data["Total"] = sum(v for k, v in data.items() if k != "Favorites")
    return render_template("tools.html", statistics=data, analytics=vc.compute_security_score())

@app.route("/tools/security-score")
@login_required
def security_score():
    if is_panic_session(): return render_template("tools.html", score_data={"score": 0, "total": 0, "weak": 0, "medium": 0, "strong": 0, "duplicates": 0, "old": 0})
    return render_template("tools.html", score_data=vc.compute_security_score())

@app.route("/tools/password-gen", methods=["GET", "POST"])
@login_required
def password_gen():
    generated = None; breach = None; strength = None
    if request.method == "POST":
        import string, random
        try: length = max(8, min(128, int(request.form.get("length", 20))))
        except ValueError: length = 20
        chars = string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}|;:,.<>?"
        generated = "".join(random.choice(chars) for _ in range(length))
        strength, _ = vc.check_password_strength(generated)
        breach = vc.check_password_breach(generated)
    return render_template("tools.html", generated=generated, strength=strength, breach=breach)

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST" and request.form.get("action") == "auto_lock":
        try:
            t = int(request.form.get("timeout", 300))
            if t >= 60: vc.set_setting("session_timeout", t); flash(f"Auto-lock set to {t} seconds.", "success")
        except ValueError: flash("Invalid value.", "danger")
        return redirect(url_for("settings"))

    timeout = vc.get_setting("session_timeout", vc.SESSION_TIMEOUT)
    if is_panic_session(): return render_template("settings.html", timeout=timeout, twofa_enabled=False, totp_secret=None, panic_enabled=False, alert_email="", alert_phone="", alert_ntfy_topic="")

    twofa_enabled, totp_secret = vc.get_2fa_status()
    panic_enabled = False
    try:
        row = vc.get_connection().execute("SELECT panic_enabled FROM master_password WHERE id = 1").fetchone()
        panic_enabled = bool(row and row[0])
    except: pass

    return render_template("settings.html", timeout=timeout, twofa_enabled=twofa_enabled, totp_secret=totp_secret, panic_enabled=panic_enabled, alert_email=vc.get_setting("alert_email", ""), alert_phone=vc.get_setting("alert_phone", ""), alert_ntfy_topic=vc.get_setting("alert_ntfy_topic", ""))

@app.route("/settings/qr")
@login_required
def settings_qr():
    if is_panic_session():
        return "Forbidden", 403
    _, totp_secret = vc.get_2fa_status()
    if not totp_secret:
        return "2FA secret not available", 404
    uri = vc.get_totp_uri(totp_secret)
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return send_file(buf, mimetype="image/png")

@app.route("/settings/alerts", methods=["POST"])
@login_required
def update_alerts():
    if is_panic_session(): return redirect(url_for("settings"))
    email, phone, topic = request.form.get("alert_email", "").strip(), request.form.get("alert_phone", "").strip(), request.form.get("alert_ntfy_topic", "").strip()
    vc.set_setting("alert_email", email); vc.set_setting("alert_phone", phone); vc.set_setting("alert_ntfy_topic", topic)
    vc.set_setting("alert_email_enabled", "1" if request.form.get("email_enabled") and email else "0")
    vc.set_setting("alert_sms_enabled", "1" if request.form.get("sms_enabled") and phone else "0")
    vc.set_setting("alert_push_enabled", "1" if request.form.get("push_enabled") and topic else "0")
    vc.set_setting("alert_camera_enabled", "1" if request.form.get("camera_enabled") else "0")
    vc.set_setting("alert_location_enabled", "1" if request.form.get("location_enabled") else "0")
    flash("✅ Alert preferences updated.", "success"); return redirect(url_for("settings"))

@app.route("/test-alerts", methods=["POST"])
@login_required
def test_alerts():
    if not is_panic_session():
        try: alerts_module.trigger_panic_alerts(request.remote_addr, request.headers.get("User-Agent", ""), "TEST_ALERT"); flash("🧪 Test alerts triggered! Check your email.", "success")
        except Exception as e: flash(f"❌ Alert test failed: {e}", "danger")
    return redirect(url_for("settings"))

@app.route("/settings/test-camera", methods=["POST"])
@login_required
def test_camera_route():
    if is_panic_session(): return redirect(url_for("settings"))
    try:
        result = alerts_module.test_camera()
        if result["capture"] == "success": flash(f"✅ Camera working! Saved: {os.path.basename(result['captured_path'])}", "success")
        else: flash(f"❌ Camera failed: {result['error']}", "danger")
    except Exception as e: flash(f"❌ Test error: {e}", "danger")
    return redirect(url_for("settings"))

@app.route("/settings/toggle-2fa", methods=["POST"])
@login_required
def toggle_2fa():
    if is_panic_session(): return redirect(url_for("settings"))
    enabled, secret = vc.get_2fa_status()
    if enabled: vc.set_2fa(False); flash("2FA disabled.", "info")
    else:
        if not secret:
            import pyotp; secret = pyotp.random_base32()
        vc.set_2fa(True, secret); flash("2FA enabled.", "success")
    return redirect(url_for("settings"))

@app.route("/settings/change-password", methods=["POST"])
@login_required
def change_password():
    if is_panic_session(): return redirect(url_for("settings"))
    old, new, confirm = request.form.get("old_password", ""), request.form.get("new_password", ""), request.form.get("confirm", "")
    if new != confirm or len(new) < 8: flash("Invalid or mismatched passwords.", "danger"); return redirect(url_for("settings"))
    ok, msg = vc.change_master_password(old, new)
    if not ok: flash(msg, "danger"); return redirect(url_for("settings"))
    info = vc.verify_password(new)
    if info and info.get("master_key"):
        sid = session.get("sid")
        if sid in AUTH_SESSIONS: AUTH_SESSIONS[sid]["fernet_key"] = info["master_key"]
    flash("Password changed.", "success"); return redirect(url_for("settings"))

@app.route("/panic/setup", methods=["GET", "POST"])
@login_required
def panic_setup():
    if is_panic_session(): return redirect(url_for("dashboard"))
    if request.method == "POST":
        panic = request.form.get("panic_password", "").strip()
        if len(panic) < 6: flash("Panic password must be at least 6 characters.", "danger"); return redirect(url_for("panic_setup"))
        vc.set_panic_password(panic); vc.log_action("PANIC_CONFIGURED", "Panic mode enabled"); flash("✅ Panic mode configured.", "success"); return redirect(url_for("settings"))
    return render_template("panic_setup.html")

@app.route("/threats")
@login_required
def threats():
    if is_panic_session(): return render_template("threats.html", threats=[], count_24h=0)
    return render_template("threats.html", threats=vc.get_recent_threats(50), count_24h=vc.get_threat_count_24h())

@app.route("/backup")
@login_required
def backup():
    if is_panic_session(): flash("Backup unavailable.", "danger"); return redirect(url_for("dashboard"))
    return render_template("backup.html")

@app.route("/backup/export", methods=["POST"])
@login_required
def backup_export():
    if is_panic_session(): return redirect(url_for("backup"))
    password = request.form.get("backup_password", "")
    if not password: flash("Password required.", "danger"); return redirect(url_for("backup"))
    blob, err = vc.export_backup(password)
    if err: flash(f"Export failed: {err}", "danger"); return redirect(url_for("backup"))
    filename = f"aegis_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.enc"
    vc.log_action("BACKUP_EXPORT", filename)
    return send_file(io.BytesIO(blob), mimetype="application/octet-stream", as_attachment=True, download_name=filename)

@app.route("/backup/import", methods=["POST"])
@login_required
def backup_import():
    if is_panic_session(): return redirect(url_for("backup"))
    f = request.files.get("backup_file")
    password = request.form.get("backup_password", "")
    if not f or not password: flash("File and password required.", "danger"); return redirect(url_for("backup"))
    if request.form.get("confirm_overwrite") != "yes": flash("Please check overwrite.", "warning"); return redirect(url_for("backup"))
    try:
        ok, msg = vc.import_backup(f.read(), password)
        if ok:
            sid = session.pop("sid", None)
            if sid: AUTH_SESSIONS.pop(sid, None); PANIC_MODE_SESSIONS.discard(sid)
            vc.clear_fernet_key(); flash(f"✅ {msg}", "success"); return redirect(url_for("login"))
        flash(f"❌ Import failed: {msg}", "danger")
    except Exception as e: flash(f"❌ Import error: {e}", "danger")
    return redirect(url_for("backup"))

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)