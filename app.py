import os
import cv2
import time
import io
import uuid
import base64
import threading
import html
import json
import traceback
import sqlite3
import urllib.request
import pyotp
import qrcode
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, session, jsonify, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, InvalidToken

# .env file load karo (agar exist karti hai)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from alerts import send_email_alert
from vault_core import encrypt_data, decrypt_data, cipher
import shamir

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "CHANGE_ME_DEV_ONLY_SECRET_KEY")
app.permanent_session_lifetime = timedelta(minutes=15)
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024

UNLOCKED_TEAM_VAULTS = {}
THRESHOLD_UNLOCK_MINUTES = 15
PANIC_ALERT_EMAIL = os.environ.get("PANIC_EMAIL", "")
DB_PATH = "sensitive_vault.db"


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=30.0, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def ensure_team_vault(owner_id):
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, vault_name, threshold_enabled, threshold_unlocked, threshold_dek_verifier "
        "FROM vaults WHERE id=? AND is_master=0 AND is_decoy=0",
        (owner_id,)
    )
    owner_row = cursor.fetchone()
    if not owner_row:
        conn.close()
        return None

    cursor.execute("SELECT id FROM vaults WHERE is_team_vault=1 AND team_owner_id=?", (owner_id,))
    trow = cursor.fetchone()
    if trow:
        conn.close()
        return trow[0]

    owner_vault_name = owner_row[1]
    team_name = f"{owner_vault_name} (Team)"
    team_username = f"team_{owner_id}_{uuid.uuid4().hex[:8]}"
    fake_pwd = generate_password_hash(uuid.uuid4().hex)

    cursor.execute(
        "INSERT INTO vaults (vault_name, username, password_hash, is_master, is_team_vault, team_owner_id) "
        "VALUES (?, ?, ?, 0, 1, ?)",
        (team_name, team_username, fake_pwd, owner_id)
    )
    team_id = cursor.lastrowid

    cursor.execute("SELECT 1 FROM vaults WHERE shared_vault_id=? LIMIT 1", (owner_id,))
    has_guests = cursor.fetchone() is not None

    if (owner_row[2] == 1) or has_guests:
        cursor.execute("UPDATE secrets SET vault_id=? WHERE vault_id=?", (team_id, owner_id))
        cursor.execute("UPDATE files SET vault_id=? WHERE vault_id=?", (team_id, owner_id))
        cursor.execute("UPDATE vault_threshold_shares SET vault_id=? WHERE vault_id=?", (team_id, owner_id))

        cursor.execute(
            "UPDATE vaults SET threshold_enabled=?, threshold_unlocked=?, threshold_dek_verifier=? WHERE id=?",
            (owner_row[2], owner_row[3], owner_row[4], team_id)
        )
        cursor.execute(
            "UPDATE vaults SET threshold_enabled=0, threshold_unlocked=0, threshold_dek_verifier=NULL WHERE id=?",
            (owner_id,)
        )

        if owner_id in UNLOCKED_TEAM_VAULTS:
            UNLOCKED_TEAM_VAULTS[team_id] = UNLOCKED_TEAM_VAULTS.pop(owner_id)

        cursor.execute("UPDATE vaults SET shared_vault_id=? WHERE shared_vault_id=?", (team_id, owner_id))
        cursor.execute("UPDATE invites SET owner_id=? WHERE owner_id=?", (team_id, owner_id))

    conn.commit()
    conn.close()
    return team_id


def get_active_vault_id():
    if session.get('is_panic_session'):
        return session['vault_id']

    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT shared_vault_id, id, is_team_vault FROM vaults WHERE id=?", (session['vault_id'],))
    row = c.fetchone()

    if session.get('personal_mode', False):
        conn.close()
        return session['vault_id']

    if row and row[0]:
        conn.close()
        return row[0]

    c.execute("SELECT id FROM vaults WHERE is_team_vault=1 AND team_owner_id=?", (session['vault_id'],))
    trow = c.fetchone()
    conn.close()
    if trow:
        return trow[0]

    return session['vault_id']


def set_team_vault_unlocked(vault_id, fernet_key):
    UNLOCKED_TEAM_VAULTS[vault_id] = {
        "key": fernet_key,
        "expires": datetime.now() + timedelta(minutes=THRESHOLD_UNLOCK_MINUTES)
    }
    conn = get_db()
    c = conn.cursor()
    c.execute("UPDATE vaults SET threshold_unlocked=1 WHERE id=?", (vault_id,))
    conn.commit()
    conn.close()


def lock_team_vault(vault_id):
    UNLOCKED_TEAM_VAULTS.pop(vault_id, None)
    conn = get_db()
    c = conn.cursor()
    c.execute("UPDATE vaults SET threshold_unlocked=0 WHERE id=?", (vault_id,))
    c.execute(
        "UPDATE vault_threshold_shares SET is_submitted=0, submitted_at=NULL WHERE vault_id=?",
        (vault_id,)
    )
    conn.commit()
    conn.close()


def try_reconstruct_vault_from_db(vault_id):
    if not vault_id:
        return False
    cache = UNLOCKED_TEAM_VAULTS.get(vault_id)
    if cache and cache["expires"] > datetime.now():
        return True

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT threshold_enabled, threshold_dek_verifier FROM vaults WHERE id=?", (vault_id,))
    meta = cursor.fetchone()
    if not meta or meta[0] != 1:
        conn.close()
        return False

    cursor.execute(
        "SELECT share_code FROM vault_threshold_shares WHERE vault_id=? AND is_submitted=1",
        (vault_id,)
    )
    submitted_codes = [r[0] for r in cursor.fetchall()]
    conn.close()

    if len(submitted_codes) >= shamir.THRESHOLD:
        try:
            recovered_raw = shamir.combine_shares(submitted_codes, t=shamir.THRESHOLD)
            recovered_fernet_key = base64.urlsafe_b64encode(recovered_raw)
            f_rec = Fernet(recovered_fernet_key)
            decrypted_check = f_rec.decrypt(meta[1].encode()).decode()
            if decrypted_check == "AEGIS_TEAM_THRESHOLD_VERIFIED":
                set_team_vault_unlocked(vault_id, recovered_fernet_key)
                return True
        except Exception as e:
            print(f"[AUTO RECONSTRUCT ERR] {e}")
    return False


def is_vault_locked(vault_id):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT threshold_enabled FROM vaults WHERE id=?", (vault_id,))
    row = c.fetchone()
    conn.close()
    if not row or row[0] == 0:
        return False

    cache = UNLOCKED_TEAM_VAULTS.get(vault_id)
    if cache:
        if cache["expires"] > datetime.now():
            return False
        else:
            lock_team_vault(vault_id)
            return True

    if try_reconstruct_vault_from_db(vault_id):
        return False
    return True


def get_vault_cipher_for_id(vault_id):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT threshold_enabled, threshold_unlocked FROM vaults WHERE id=?", (vault_id,))
    row = c.fetchone()
    conn.close()
    if not row or row[0] == 0:
        return cipher

    cache = UNLOCKED_TEAM_VAULTS.get(vault_id)
    if cache:
        if cache["expires"] > datetime.now():
            return Fernet(cache["key"])
        else:
            lock_team_vault(vault_id)
            return None

    if try_reconstruct_vault_from_db(vault_id):
        cache = UNLOCKED_TEAM_VAULTS.get(vault_id)
        return Fernet(cache["key"])

    return None


def generate_qr_base64(secret, account_name):
    totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=account_name,
        issuer_name="AegisVault"
    )
    img = qrcode.make(totp_uri)
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    return base64.b64encode(buffered.getvalue()).decode()


def get_ip_geolocation(ip_address):
    try:
        ip = (ip_address or "").strip()
        is_local = (
            not ip or ip in ("127.0.0.1", "::1", "localhost")
            or ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.")
        )
        url = f"http://ip-api.com/json/{'' if is_local else ip}?fields=status,message,country,regionName,city,zip,lat,lon,isp,query"
        req = urllib.request.Request(url, headers={"User-Agent": "AegisVault-Panic/1.0"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode())

        if data.get("status") == "success":
            return {
                "ip": data.get("query", ip),
                "city": data.get("city") or "Unknown",
                "region": data.get("regionName") or "Unknown",
                "country": data.get("country") or "Unknown",
                "zip": data.get("zip") or "",
                "isp": data.get("isp") or "Unknown",
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "is_local_origin": is_local,
                "maps_url": f"https://www.google.com/maps?q={data.get('lat')},{data.get('lon')}" if data.get("lat") and data.get("lon") else "N/A"
            }
    except Exception as e:
        return {"error": str(e), "ip": ip_address}

    return {"error": "Geolocation lookup failed", "ip": ip_address}


def capture_panic_photo():
    os.makedirs("captures", exist_ok=True)
    try:
        cap = cv2.VideoCapture(0, cv2.CAP_DSHOW)
        if not cap.isOpened():
            cap = cv2.VideoCapture(0)
        if not cap.isOpened():
            return None
        for _ in range(10):
            cap.read()
            time.sleep(0.1)
        ret, frame = cap.read()
        cap.release()
        if not ret:
            return None
        filename = f"panic_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jpg"
        save_path = os.path.join("captures", filename)
        cv2.imwrite(save_path, frame)
        return save_path
    except Exception:
        return None


def trigger_panic_background(username, vault_name, reason="Panic triggered!",
                             client_ip=None, user_agent=None, alert_email=None):
    target_email = (alert_email or "").strip() or PANIC_ALERT_EMAIL
    if not target_email:
        print("❌ [PANIC] No alert email configured (panic_email / PANIC_EMAIL env).")
        print("   Dashboard me panic_email set karein ya .env me PANIC_EMAIL daalein.")
        return
    print(f"🚨 [PANIC] Triggered for {username}. Sending alert to: {target_email}")

    def worker():
        try:
            photo_path = capture_panic_photo()
            print(f"📸 [PANIC] Photo path: {photo_path}")
            loc = get_ip_geolocation(client_ip)
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            if "error" not in loc:
                loc_text = (
                    f"IP: {loc.get('ip')}\n"
                    f"City: {loc.get('city')}, Region: {loc.get('region')}, Country: {loc.get('country')} {loc.get('zip')}\n"
                    f"ISP: {loc.get('isp')}\n"
                    f"Coordinates: {loc.get('lat')}, {loc.get('lon')}\n"
                    f"Google Maps: {loc.get('maps_url')}"
                )
            else:
                loc_text = f"IP: {client_ip}\nLocation lookup failed: {loc.get('error')}"

            body = (
                f"🚨 PANIC / DURESS ALERT\n"
                f"Time: {now_str}\n"
                f"Username: {username}\n"
                f"Vault: {vault_name}\n"
                f"Reason: {reason}\n\n"
                f"--- LOCATION (IP-Based) ---\n"
                f"{loc_text}\n\n"
                f"--- DEVICE / BROWSER ---\n"
                f"User-Agent: {user_agent or 'Unknown'}\n\n"
                f"Webcam Photo Attached: {'Yes' if photo_path else 'No / Camera unavailable'}\n"
            )
            ok, msg = send_email_alert(target_email, "🚨 PANIC ALERT — Decoy Vault Opened!", body, photo_path)
            print(f"📧 [PANIC EMAIL RESULT] ok={ok}, msg={msg}")
        except Exception as e:
            print(f"❌ [PANIC WORKER ERROR] {e}")
            traceback.print_exc()

    threading.Thread(target=worker, daemon=True).start()


def ensure_decoy_vault(real_user_id, real_vault_name, conn=None):
    own_conn = False
    if conn is None:
        conn = get_db()
        own_conn = True

    cursor = conn.cursor()
    cursor.execute("SELECT id, vault_name FROM vaults WHERE decoy_of=? AND is_decoy=1", (real_user_id,))
    row = cursor.fetchone()
    if row:
        if own_conn:
            conn.close()
        return row[0], row[1]

    decoy_username = f"decoy_{real_user_id}_{uuid.uuid4().hex[:8]}"
    fake_pass_hash = generate_password_hash(uuid.uuid4().hex)
    cursor.execute(
        "INSERT INTO vaults (vault_name, username, password_hash, is_master, is_decoy, decoy_of) "
        "VALUES (?, ?, ?, 0, 1, ?)",
        (real_vault_name, decoy_username, fake_pass_hash, real_user_id)
    )
    decoy_id = cursor.lastrowid

    fake_records = [
        ("Netflix", "Password", {
            "version": 1, "type": "Password", "title": "Netflix",
            "username": "family@example.com", "password": "netflix2026",
            "url": "https://netflix.com"
        }),
        ("Amazon", "Password", {
            "version": 1, "type": "Password", "title": "Amazon",
            "username": "shopping@example.com", "password": "shop@12345",
            "url": "https://amazon.in"
        }),
        ("Home WiFi", "Secure Note", {
            "version": 1, "type": "Secure Note", "title": "Home WiFi",
            "content": "WiFi SSID: Home_5G\nPassword: welcomehome123"
        })
    ]
    for svc, cat, rec in fake_records:
        enc = encrypt_data(json.dumps(rec, ensure_ascii=False))
        cursor.execute(
            "INSERT INTO secrets (vault_id, service_name, category, encrypted_data, created_by) VALUES (?, ?, ?, ?, ?)",
            (decoy_id, svc, cat, enc, real_vault_name)
        )

    conn.commit()
    if own_conn:
        conn.close()
    return decoy_id, real_vault_name


@app.route('/')
def index():
    if 'vault_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/search')
def normal_search():
    q = (request.args.get('q') or '').strip()
    return redirect(url_for('dashboard'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        vault_name = request.form['vault_name'].strip()
        username = request.form['username'].strip()
        raw_password = request.form['password']
        panic_email = request.form.get('panic_email', '').strip()
        panic_password = request.form.get('panic_password', '').strip()

        if len(raw_password) < 6:
            return render_template('register.html', error="❌ Password must be at least 6 characters.")
        if panic_password and len(panic_password) < 4:
            return render_template('register.html', error="❌ Panic Password must be at least 4 characters.")

        password = generate_password_hash(raw_password)
        panic_hash = generate_password_hash(panic_password) if panic_password else None

        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                "INSERT INTO vaults (vault_name, username, password_hash, panic_email, panic_password_hash) "
                "VALUES (?, ?, ?, ?, ?)",
                (vault_name, username, password, panic_email or None, panic_hash)
            )
            user_id = cursor.lastrowid
            if panic_hash:
                ensure_decoy_vault(user_id, vault_name, conn=conn)
            conn.commit()
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            return render_template('register.html', error="❌ Username exists. Try another one.")
        finally:
            conn.close()
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'vault_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, vault_name, password_hash, is_master, is_2fa_enabled, failed_attempts, lockout_until, "
            "totp_failed_attempts, totp_lockout_until, panic_password_hash, panic_email, shared_vault_id "
            "FROM vaults WHERE username=? AND is_decoy=0",
            (username,)
        )
        user = cursor.fetchone()

        if user:
            (user_id, vault_name, pwd_hash, is_master, is_2fa,
             failed_attempts, lockout_until, totp_failed_attempts, totp_lockout_until,
             panic_password_hash, panic_email, shared_vault_id) = user

            if lockout_until:
                lockout_time = datetime.strptime(lockout_until, '%Y-%m-%d %H:%M:%S.%f')
                if datetime.now() < lockout_time:
                    time_left = (lockout_time - datetime.now()).seconds // 60 + 1
                    conn.close()
                    return render_template('login.html', error=f"🚨 Account Locked! Try again in {time_left} minutes.")

            if check_password_hash(pwd_hash, password):
                cursor.execute("UPDATE vaults SET failed_attempts=0, lockout_until=NULL WHERE id=?", (user_id,))
                conn.commit()

                if is_2fa == 1:
                    if totp_lockout_until:
                        totp_lock_time = datetime.strptime(totp_lockout_until, '%Y-%m-%d %H:%M:%S.%f')
                        if datetime.now() < totp_lock_time:
                            time_left = (totp_lock_time - datetime.now()).seconds // 60 + 1
                            conn.close()
                            return render_template('login.html', error=f"🚨 2FA Locked due to wrong attempts! Try again in {time_left} minutes.")
                    session['pre_2fa_id'] = user_id
                    conn.close()
                    return redirect(url_for('verify_2fa'))
                else:
                    session.permanent = True
                    session['personal_mode'] = False if shared_vault_id else True
                    session['is_panic_session'] = False
                    session.update({
                        'vault_id': user_id,
                        'vault_name': vault_name,
                        'is_master': bool(is_master)
                    })
                    cursor.execute(
                        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) "
                        "VALUES (?, ?, ?, 'LOGIN', ?, ?)",
                        (user_id, request.remote_addr, request.user_agent.string[:500], f"{vault_name} logged in", vault_name)
                    )
                    conn.commit()
                    conn.close()
                    return redirect(url_for('dashboard'))

            elif panic_password_hash and check_password_hash(panic_password_hash, password):
                decoy_id, decoy_name = ensure_decoy_vault(user_id, vault_name, conn=conn)
                conn.commit()
                conn.close()

                trigger_panic_background(
                    username=username,
                    vault_name=vault_name,
                    reason="Panic/Duress password entered on /login -> Decoy Vault opened",
                    client_ip=request.remote_addr,
                    user_agent=request.user_agent.string,
                    alert_email=panic_email
                )

                c2 = get_db()
                c2.execute(
                    "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) "
                    "VALUES (?, ?, ?, 'PANIC LOGIN', ?, ?)",
                    (user_id, request.remote_addr, request.user_agent.string[:500],
                     f"Panic/Duress password used -> Decoy Vault opened; Alert sent to {panic_email or PANIC_ALERT_EMAIL}",
                     vault_name)
                )
                c2.commit()
                c2.close()

                session.permanent = True
                session['is_panic_session'] = True
                session['real_vault_id'] = user_id
                session['real_username'] = username
                session['personal_mode'] = True
                session['vault_id'] = decoy_id
                session['vault_name'] = decoy_name
                session['is_master'] = False
                return redirect(url_for('dashboard'))

            else:
                failed_attempts = (failed_attempts or 0) + 1
                if failed_attempts >= 5:
                    lock_time = (datetime.now() + timedelta(minutes=15)).strftime('%Y-%m-%d %H:%M:%S.%f')
                    cursor.execute(
                        "UPDATE vaults SET failed_attempts=0, lockout_until=? WHERE id=?",
                        (lock_time, user_id)
                    )
                    conn.commit()
                    conn.close()
                    return render_template('login.html', error="🚨 Account Locked! 5 wrong attempts. Locked for 15 minutes.")
                else:
                    cursor.execute("UPDATE vaults SET failed_attempts=? WHERE id=?", (failed_attempts, user_id))
                    conn.commit()
                    conn.close()
                    return render_template('login.html', error=f"❌ Wrong Password! Attempt {failed_attempts}/5.")

        conn.close()
        return render_template('login.html', error="❌ User Not Found!")
    return render_template('login.html')


@app.route('/panic_beacon', methods=['POST'])
def panic_beacon():
    if not session.get('is_panic_session'):
        return jsonify({"status": "ignored"}), 200

    try:
        data = request.get_json(silent=True) or {}
        real_uid = session.get('real_vault_id')
        real_user = session.get('real_username', 'Unknown')

        target_email = PANIC_ALERT_EMAIL
        if real_uid:
            c0 = get_db()
            row = c0.execute("SELECT panic_email FROM vaults WHERE id=?", (real_uid,)).fetchone()
            c0.close()
            if row and row[0]:
                target_email = row[0].strip()

        loc_extra = ""
        if 'lat' in data and 'lon' in data:
            loc_extra += (
                f"\n--- EXACT GPS LOCATION (Browser Granted) ---\n"
                f"Latitude: {data.get('lat')}\n"
                f"Longitude: {data.get('lon')}\n"
                f"Accuracy: {data.get('accuracy')} meters\n"
                f"Google Maps: https://www.google.com/maps?q={data.get('lat')},{data.get('lon')}\n"
            )

        dev_info = (
            f"\n--- CLIENT DEVICE METADATA ---\n"
            f"Screen: {data.get('screen', 'Unknown')}\n"
            f"Timezone: {data.get('tz', 'Unknown')}\n"
            f"Language: {data.get('lang', 'Unknown')}\n"
            f"Platform: {data.get('platform', 'Unknown')}\n"
        )

        ip_loc = get_ip_geolocation(request.remote_addr)
        body = (
            f"🚨 PANIC BEACON UPDATE (Decoy Session Active)\n"
            f"Real User: {real_user}\n"
            f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"IP: {request.remote_addr}\n"
            f"IP Location: {ip_loc}\n"
            f"{loc_extra}"
            f"{dev_info}"
        )
        if target_email:
            threading.Thread(
                target=send_email_alert,
                args=(target_email, "📍 PANIC ALERT — Location & Device Beacon", body, None),
                daemon=True
            ).start()

        if real_uid:
            c = get_db()
            c.execute(
                "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) "
                "VALUES (?, ?, ?, 'PANIC BEACON', ?, ?)",
                (real_uid, request.remote_addr, request.user_agent.string[:500],
                 f"Client beacon: TZ={data.get('tz')}, Screen={data.get('screen')}, GPS={'Yes' if 'lat' in data else 'No'}",
                 real_user)
            )
            c.commit()
            c.close()
    except Exception:
        pass

    return jsonify({"status": "ok"}), 200


@app.route('/logout')
def logout():
    for vid in list(UNLOCKED_TEAM_VAULTS.keys()):
        lock_team_vault(vid)
    session.clear()
    return redirect(url_for('login'))


@app.route('/verify_2fa', methods=['GET', 'POST'])
def verify_2fa():
    if 'pre_2fa_id' not in session:
        return redirect(url_for('login'))

    user_id = session['pre_2fa_id']
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT two_factor_secret, vault_name, is_master, totp_failed_attempts, totp_lockout_until, shared_vault_id "
        "FROM vaults WHERE id=?",
        (user_id,)
    )
    user = cursor.fetchone()
    if not user:
        conn.close()
        session.pop('pre_2fa_id', None)
        return redirect(url_for('login'))

    secret, vault_name, is_master, totp_failed, totp_lockout, shared_vault_id = user

    if totp_lockout:
        lockout_time = datetime.strptime(totp_lockout, '%Y-%m-%d %H:%M:%S.%f')
        if datetime.now() < lockout_time:
            time_left = (lockout_time - datetime.now()).seconds // 60 + 1
            conn.close()
            return render_template('verify_2fa.html', error=f"🚨 Too many wrong 2FA attempts! Locked for {time_left} minutes.")

    if request.method == 'POST':
        code = request.form['totp_code'].strip()
        totp = pyotp.TOTP(secret)

        if totp.verify(code, valid_window=1):
            cursor.execute(
                "UPDATE vaults SET totp_failed_attempts=0, totp_lockout_until=NULL WHERE id=?",
                (user_id,)
            )
            session.permanent = True
            session['personal_mode'] = False if shared_vault_id else True
            session['is_panic_session'] = False
            vault_id = session.pop('pre_2fa_id')
            session.update({
                'vault_id': vault_id,
                'vault_name': vault_name,
                'is_master': bool(is_master)
            })
            cursor.execute(
                "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) "
                "VALUES (?, ?, ?, 'LOGIN', ?, ?)",
                (vault_id, request.remote_addr, request.user_agent.string[:500], f"{vault_name} logged in (2FA)", vault_name)
            )
            conn.commit()
            conn.close()
            return redirect(url_for('dashboard'))
        else:
            totp_failed = (totp_failed or 0) + 1
            if totp_failed >= 5:
                lock_until = (datetime.now() + timedelta(minutes=15)).strftime('%Y-%m-%d %H:%M:%S.%f')
                cursor.execute(
                    "UPDATE vaults SET totp_failed_attempts=0, totp_lockout_until=? WHERE id=?",
                    (lock_until, user_id)
                )
                conn.commit()
                conn.close()
                session.pop('pre_2fa_id', None)
                return render_template('verify_2fa.html', error="🚨 5 wrong 2FA attempts! 2FA Locked for 15 minutes.")
            else:
                cursor.execute(
                    "UPDATE vaults SET totp_failed_attempts=? WHERE id=?",
                    (totp_failed, user_id)
                )
                conn.commit()
                conn.close()
                return render_template('verify_2fa.html', error=f"❌ Galat 2FA Code! Attempt {totp_failed}/5.")

    conn.close()
    return render_template('verify_2fa.html')


@app.route('/set_panic_email', methods=['POST'])
def set_panic_email():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('login'))

    new_email = request.form.get('panic_email', '').strip()
    if new_email and ('@' not in new_email or '.' not in new_email):
        return "<script>alert('❌ Please enter a valid email address!'); window.location.href='/dashboard';</script>"

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE vaults SET panic_email=? WHERE id=?", (new_email or None, session['vault_id']))
    cursor.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'SET PANIC EMAIL', ?, ?)",
        (session['vault_id'], request.remote_addr, request.user_agent.string[:500],
         f"Updated Panic Alert Email to: {new_email or 'Default'}", session.get('vault_name'))
    )
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))


@app.route('/set_panic_password', methods=['POST'])
def set_panic_password():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('login'))

    panic_pwd = request.form.get('panic_password', '').strip()
    if len(panic_pwd) < 4:
        return "<script>alert('❌ Panic password must be at least 4 characters!'); window.location.href='/dashboard';</script>"

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT vault_name FROM vaults WHERE id=?", (session['vault_id'],))
    row = cursor.fetchone()
    real_name = row[0] if row else session['vault_name']

    p_hash = generate_password_hash(panic_pwd)
    cursor.execute("UPDATE vaults SET panic_password_hash=? WHERE id=?", (p_hash, session['vault_id']))
    conn.commit()
    conn.close()

    ensure_decoy_vault(session['vault_id'], real_name)

    c2 = get_db()
    c2.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'SET PANIC PASSWORD', ?, ?)",
        (session['vault_id'], request.remote_addr, request.user_agent.string[:500],
         "Configured Duress/Decoy Vault password", session.get('vault_name'))
    )
    c2.commit()
    c2.close()
    return redirect(url_for('dashboard'))


@app.route('/setup_2fa')
def setup_2fa():
    if 'vault_id' not in session:
        return redirect(url_for('login'))
    secret = pyotp.random_base32()
    session['temp_2fa_secret'] = secret
    qr_base64 = generate_qr_base64(secret, session['vault_name'])
    return render_template('setup_2fa.html', qr_code=qr_base64)


@app.route('/enable_2fa', methods=['POST'])
def enable_2fa():
    if 'vault_id' not in session or 'temp_2fa_secret' not in session:
        return redirect(url_for('login'))

    code = request.form.get('totp_code', '').strip()
    secret = session['temp_2fa_secret']

    if pyotp.TOTP(secret).verify(code, valid_window=1):
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE vaults SET two_factor_secret=?, is_2fa_enabled=1, "
            "totp_failed_attempts=0, totp_lockout_until=NULL WHERE id=?",
            (secret, session['vault_id'])
        )
        conn.commit()
        conn.close()
        session.pop('temp_2fa_secret', None)
        return redirect(url_for('dashboard'))

    qr_base64 = generate_qr_base64(secret, session['vault_name'])
    return render_template('setup_2fa.html', qr_code=qr_base64, error="❌ Galat Code! Try again.")


@app.route('/disable_2fa', methods=['POST'])
def disable_2fa():
    if 'vault_id' not in session:
        return redirect(url_for('login'))
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE vaults SET is_2fa_enabled=0, two_factor_secret=NULL, "
        "totp_failed_attempts=0, totp_lockout_until=NULL WHERE id=?",
        (session['vault_id'],)
    )
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))


@app.route('/reset_2fa/<int:user_id>', methods=['POST'])
def reset_2fa(user_id):
    if not session.get('is_master'):
        return "Access Denied!", 403
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE vaults SET is_2fa_enabled=0, two_factor_secret=NULL, "
        "totp_failed_attempts=0, totp_lockout_until=NULL WHERE id=? AND is_master=0",
        (user_id,)
    )
    cursor.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'RESET 2FA', ?, ?)",
        (session['vault_id'], request.remote_addr, request.user_agent.string[:500],
         f"Master reset 2FA for user ID {user_id}", session.get('vault_name'))
    )
    conn.commit()
    conn.close()
    return redirect(url_for('view_user', user_id=user_id))


@app.route('/generate_invite', methods=['POST'])
def generate_invite():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('login'))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT shared_vault_id FROM vaults WHERE id=?", (session['vault_id'],))
    urow = cursor.fetchone()
    if urow and urow[0]:
        conn.close()
        return "<script>alert('❌ You are a member of another team. Leave that team before inviting to your own team.'); window.location.href='/dashboard';</script>"

    conn.close()
    team_id = ensure_team_vault(session['vault_id'])
    if not team_id:
        return redirect(url_for('dashboard'))

    token = uuid.uuid4().hex
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO invites (owner_id, invite_token) VALUES (?, ?)",
        (team_id, token)
    )
    cursor.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'GENERATE INVITE', ?, ?)",
        (team_id, request.remote_addr, request.user_agent.string[:500],
         "Generated team invite link", session.get('vault_name'))
    )
    conn.commit()
    conn.close()

    session['personal_mode'] = False
    return redirect(url_for('dashboard', invite_link=url_for('join_vault', token=token, _external=True)))


@app.route('/join_vault/<token>')
def join_vault(token):
    if 'vault_id' not in session:
        return redirect(url_for('login'))
    if session.get('is_panic_session'):
        return redirect(url_for('dashboard'))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT owner_id FROM invites WHERE invite_token=?", (token,))
    invite = cursor.fetchone()
    if not invite:
        conn.close()
        return "<script>alert('❌ Invalid Invite Link!'); window.location.href='/dashboard';</script>"

    inviter_id = invite[0]
    cursor.execute("SELECT id, is_team_vault, team_owner_id FROM vaults WHERE id=?", (inviter_id,))
    vr = cursor.fetchone()
    if not vr:
        conn.close()
        return "<script>alert('❌ Invalid Invite Link!'); window.location.href='/dashboard';</script>"

    if vr[1] == 1:
        team_id = vr[0]
        owner_user_id = vr[2]
        conn.close()
    else:
        owner_user_id = vr[0]
        conn.close()
        team_id = ensure_team_vault(owner_user_id)
        if not team_id:
            return "<script>alert('❌ Invalid Invite Link!'); window.location.href='/dashboard';</script>"

    if owner_user_id == session['vault_id']:
        return """
        <div style="text-align: center; margin-top: 100px; font-family: sans-serif; background: #090e17; color: white; height: 100vh; padding-top: 100px;">
            <h1 style="color: #f59e0b; font-size: 50px;">👑 You are the Owner!</h1>
            <h2>Aap apne hi invite link par join nahi kar sakte.</h2>
            <br><a href="/dashboard" style="background: #3b82f6; color: white; padding: 12px 24px; text-decoration: none; border-radius: 8px; font-weight: bold;">⬅ Back to Dashboard</a>
        </div>"""

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE vaults SET shared_vault_id=? WHERE id=?", (team_id, session['vault_id']))
    cursor.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'JOIN TEAM', ?, ?)",
        (team_id, request.remote_addr, request.user_agent.string[:500],
         f"{session.get('vault_name')} joined team vault", session.get('vault_name'))
    )
    conn.commit()
    conn.close()
    session['personal_mode'] = False
    return redirect(url_for('dashboard'))


@app.route('/join_team', methods=['POST'])
def join_team():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('login'))
    invite_input = request.form['invite_code'].strip()

    token = invite_input.split('/')[-1] if '/' in invite_input else invite_input

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT owner_id FROM invites WHERE invite_token=?", (token,))
    invite = cursor.fetchone()
    if not invite:
        conn.close()
        return "<script>alert('❌ Invalid Invite Code! Please check and try again.'); window.location.href='/dashboard';</script>"

    inviter_id = invite[0]
    cursor.execute("SELECT id, is_team_vault, team_owner_id FROM vaults WHERE id=?", (inviter_id,))
    vr = cursor.fetchone()
    if not vr:
        conn.close()
        return "<script>alert('❌ Invalid Invite Code!'); window.location.href='/dashboard';</script>"

    if vr[1] == 1:
        team_id = vr[0]
        owner_user_id = vr[2]
        conn.close()
    else:
        owner_user_id = vr[0]
        conn.close()
        team_id = ensure_team_vault(owner_user_id)
        if not team_id:
            return "<script>alert('❌ Invalid Invite Code!'); window.location.href='/dashboard';</script>"

    if owner_user_id == session['vault_id']:
        return "<script>alert('❌ Aap apne hi team mein join nahi kar sakte!'); window.location.href='/dashboard';</script>"

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE vaults SET shared_vault_id=? WHERE id=?", (team_id, session['vault_id']))
    cursor.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'JOIN TEAM', ?, ?)",
        (team_id, request.remote_addr, request.user_agent.string[:500],
         f"{session.get('vault_name')} joined team vault via code", session.get('vault_name'))
    )
    conn.commit()
    conn.close()
    session['personal_mode'] = False
    return redirect(url_for('dashboard'))


@app.route('/switch_vault', methods=['POST'])
def switch_vault():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('dashboard'))
    new_mode = not session.get('personal_mode', False)
    if not new_mode:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT shared_vault_id FROM vaults WHERE id=?", (session['vault_id'],))
        r = cursor.fetchone()
        conn.close()
        if r and not r[0]:
            ensure_team_vault(session['vault_id'])
    session['personal_mode'] = new_mode
    return redirect(url_for('dashboard'))


@app.route('/leave_team', methods=['POST'])
def leave_team():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('dashboard'))
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT shared_vault_id FROM vaults WHERE id=?", (session['vault_id'],))
    r = cursor.fetchone()
    if r and r[0]:
        cursor.execute("UPDATE vaults SET shared_vault_id=NULL WHERE id=?", (session['vault_id'],))
        conn.commit()
    conn.close()
    session['personal_mode'] = True
    return redirect(url_for('dashboard'))


@app.route('/remove_member/<int:member_id>', methods=['POST'])
def remove_member(member_id):
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('login'))
    active_vault_id = get_active_vault_id()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT is_team_vault, team_owner_id FROM vaults WHERE id=?", (active_vault_id,))
    row = cursor.fetchone()
    if not row or row[0] != 1 or row[1] != session['vault_id']:
        conn.close()
        return "Access Denied!", 403

    cursor.execute("UPDATE vaults SET shared_vault_id=NULL WHERE id=? AND shared_vault_id=?", (member_id, active_vault_id))
    cursor.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'REMOVE MEMBER', ?, ?)",
        (active_vault_id, request.remote_addr, request.user_agent.string[:500],
         f"Removed member ID: {member_id}", session.get('vault_name'))
    )
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))


@app.route('/enable_threshold', methods=['POST'])
def enable_threshold():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('login'))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT shared_vault_id FROM vaults WHERE id=?", (session['vault_id'],))
    urow = cursor.fetchone()
    conn.close()
    if urow and urow[0]:
        return "Only Team Owner can enable Threshold Recovery on this vault.", 403

    team_id = ensure_team_vault(session['vault_id'])
    if not team_id:
        return redirect(url_for('dashboard'))
    session['personal_mode'] = False
    active_vault_id = team_id

    conn = get_db()
    cursor = conn.cursor()

    team_dek = Fernet.generate_key()
    dek_raw = base64.urlsafe_b64decode(team_dek)
    f_team = Fernet(team_dek)
    verifier_token = f_team.encrypt(b"AEGIS_TEAM_THRESHOLD_VERIFIED").decode()
    shares = shamir.split_secret(dek_raw, t=shamir.THRESHOLD, n=shamir.TOTAL_SHARES)

    cursor.execute("SELECT id, vault_name FROM vaults WHERE id=? OR shared_vault_id=?", (active_vault_id, active_vault_id))
    members = cursor.fetchall()

    guardians = []
    for m_id, m_name in members[:7]:
        guardians.append((m_name, m_id))
    idx_pad = 1
    while len(guardians) < 7:
        guardians.append((f"Guardian-Backup-{idx_pad}", None))
        idx_pad += 1

    cursor.execute("SELECT id, encrypted_data FROM secrets WHERE vault_id=?", (active_vault_id,))
    for sid, enc in cursor.fetchall():
        try:
            raw = cipher.decrypt(enc.encode()).decode()
            new_enc = f_team.encrypt(raw.encode()).decode()
            cursor.execute("UPDATE secrets SET encrypted_data=? WHERE id=?", (new_enc, sid))
        except Exception:
            pass

    cursor.execute("SELECT id, encrypted_data FROM files WHERE vault_id=?", (active_vault_id,))
    for fid, blob in cursor.fetchall():
        try:
            raw = cipher.decrypt(blob)
            new_blob = f_team.encrypt(raw)
            cursor.execute("UPDATE files SET encrypted_data=? WHERE id=?", (new_blob, fid))
        except Exception:
            pass

    cursor.execute("DELETE FROM vault_threshold_shares WHERE vault_id=?", (active_vault_id,))
    for i, s in enumerate(shares):
        g_name, g_id = guardians[i]
        cursor.execute(
            "INSERT INTO vault_threshold_shares (vault_id, share_index, guardian_name, guardian_vault_id, share_code, is_submitted) "
            "VALUES (?, ?, ?, ?, ?, 0)",
            (active_vault_id, s['index'], g_name, g_id, s['code'])
        )

    cursor.execute(
        "UPDATE vaults SET threshold_enabled=1, threshold_unlocked=0, threshold_dek_verifier=? WHERE id=?",
        (verifier_token, active_vault_id)
    )
    cursor.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'ENABLE THRESHOLD', ?, ?)",
        (active_vault_id, request.remote_addr, request.user_agent.string[:500],
         "Enabled (5,7) Shamir Threshold Encryption & Recovery", session.get('vault_name'))
    )
    conn.commit()
    conn.close()

    lock_team_vault(active_vault_id)
    return redirect(url_for('dashboard'))


@app.route('/submit_threshold_share', methods=['POST'])
def submit_threshold_share():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('login'))
    active_vault_id = get_active_vault_id()

    submitted_code = request.form.get('share_code', '').strip()
    share_id = request.form.get('share_id')

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT threshold_enabled, threshold_dek_verifier FROM vaults WHERE id=?", (active_vault_id,))
    meta = cursor.fetchone()
    if not meta or meta[0] != 1:
        conn.close()
        return redirect(url_for('dashboard'))

    if share_id:
        cursor.execute(
            "SELECT guardian_vault_id, is_submitted, share_code FROM vault_threshold_shares WHERE id=? AND vault_id=?",
            (share_id, active_vault_id)
        )
        srow = cursor.fetchone()
        if not srow:
            conn.close()
            return redirect(url_for('dashboard'))

        g_vault_id, is_sub, code_val = srow
        cursor.execute("SELECT team_owner_id FROM vaults WHERE id=?", (active_vault_id,))
        tr = cursor.fetchone()
        is_owner_of_vault = bool(tr and tr[0] == session['vault_id'])
        if g_vault_id != session['vault_id'] and not (g_vault_id is None and is_owner_of_vault):
            conn.close()
            return "<script>alert('❌ Access Denied: You can only submit your own Guardian Share!'); window.location.href='/dashboard';</script>"

        if is_sub == 0:
            cursor.execute(
                "UPDATE vault_threshold_shares SET is_submitted=1, submitted_at=CURRENT_TIMESTAMP WHERE id=?",
                (share_id,)
            )
            submitted_code = code_val

    elif submitted_code:
        try:
            shamir.parse_share(submitted_code)
        except Exception:
            conn.close()
            return "<script>alert('❌ Invalid Share Code format!'); window.location.href='/dashboard';</script>"

        cursor.execute(
            "UPDATE vault_threshold_shares SET is_submitted=1, submitted_at=CURRENT_TIMESTAMP "
            "WHERE vault_id=? AND share_code=? AND is_submitted=0",
            (active_vault_id, submitted_code)
        )
        if cursor.rowcount == 0:
            conn.close()
            return "<script>alert('❌ Share Code not found or already submitted!'); window.location.href='/dashboard';</script>"

    cursor.execute(
        "SELECT share_code FROM vault_threshold_shares WHERE vault_id=? AND is_submitted=1",
        (active_vault_id,)
    )
    submitted_codes = [r[0] for r in cursor.fetchall()]

    unlocked_now = False
    if len(submitted_codes) >= shamir.THRESHOLD:
        try:
            recovered_raw = shamir.combine_shares(submitted_codes, t=shamir.THRESHOLD)
            recovered_fernet_key = base64.urlsafe_b64encode(recovered_raw)
            f_rec = Fernet(recovered_fernet_key)
            decrypted_check = f_rec.decrypt(meta[1].encode()).decode()
            if decrypted_check == "AEGIS_TEAM_THRESHOLD_VERIFIED":
                UNLOCKED_TEAM_VAULTS[active_vault_id] = {
                    "key": recovered_fernet_key,
                    "expires": datetime.now() + timedelta(minutes=THRESHOLD_UNLOCK_MINUTES)
                }
                cursor.execute("UPDATE vaults SET threshold_unlocked=1 WHERE id=?", (active_vault_id,))
                unlocked_now = True
        except Exception as e:
            print(f"[SUBMIT COMBINE ERR] {e}")

    cursor.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, ?, ?, ?)",
        (active_vault_id, request.remote_addr, request.user_agent.string[:500],
         'THRESHOLD UNLOCKED' if unlocked_now else 'SUBMIT THRESHOLD SHARE',
         f"{session.get('vault_name')} submitted a share ({len(submitted_codes)}/5)",
         session.get('vault_name'))
    )

    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))


@app.route('/reset_threshold', methods=['POST'])
def reset_threshold():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('login'))
    active_vault_id = get_active_vault_id()

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT is_team_vault, team_owner_id FROM vaults WHERE id=?", (active_vault_id,))
    vr = cursor.fetchone()
    if not vr or vr[0] != 1 or vr[1] != session['vault_id']:
        conn.close()
        return "Only Team Owner can regenerate shares.", 403

    cache = UNLOCKED_TEAM_VAULTS.get(active_vault_id)
    if not cache or cache["expires"] <= datetime.now():
        if not try_reconstruct_vault_from_db(active_vault_id):
            conn.close()
            return "<script>alert('🔒 Vault must be UNLOCKED with 5 shares before regenerating shares!'); window.location.href='/dashboard';</script>"
        cache = UNLOCKED_TEAM_VAULTS.get(active_vault_id)

    team_dek = cache["key"]
    dek_raw = base64.urlsafe_b64decode(team_dek)
    f_team = Fernet(team_dek)
    verifier_token = f_team.encrypt(b"AEGIS_TEAM_THRESHOLD_VERIFIED").decode()
    shares = shamir.split_secret(dek_raw, t=shamir.THRESHOLD, n=shamir.TOTAL_SHARES)

    cursor.execute("SELECT id, vault_name FROM vaults WHERE id=? OR shared_vault_id=?", (active_vault_id, active_vault_id))
    members = cursor.fetchall()

    guardians = []
    for m_id, m_name in members[:7]:
        guardians.append((m_name, m_id))
    idx_pad = 1
    while len(guardians) < 7:
        guardians.append((f"Guardian-Backup-{idx_pad}", None))
        idx_pad += 1

    cursor.execute("DELETE FROM vault_threshold_shares WHERE vault_id=?", (active_vault_id,))
    for i, s in enumerate(shares):
        g_name, g_id = guardians[i]
        cursor.execute(
            "INSERT INTO vault_threshold_shares (vault_id, share_index, guardian_name, guardian_vault_id, share_code, is_submitted) "
            "VALUES (?, ?, ?, ?, ?, 0)",
            (active_vault_id, s['index'], g_name, g_id, s['code'])
        )

    cursor.execute(
        "UPDATE vaults SET threshold_enabled=1, threshold_unlocked=0, threshold_dek_verifier=? WHERE id=?",
        (verifier_token, active_vault_id)
    )
    cursor.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'RESET THRESHOLD', ?, ?)",
        (active_vault_id, request.remote_addr, request.user_agent.string[:500],
         "Regenerated 7 shares & locked vault", session.get('vault_name'))
    )
    conn.commit()
    conn.close()

    lock_team_vault(active_vault_id)
    return redirect(url_for('dashboard'))


@app.route('/disable_threshold', methods=['POST'])
def disable_threshold():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('login'))
    active_vault_id = get_active_vault_id()

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT is_team_vault, team_owner_id FROM vaults WHERE id=?", (active_vault_id,))
    vr = cursor.fetchone()
    if not vr or vr[0] != 1 or vr[1] != session['vault_id']:
        conn.close()
        return "Only Team Owner can disable Threshold Recovery.", 403

    cache = UNLOCKED_TEAM_VAULTS.get(active_vault_id)
    if not cache or cache["expires"] <= datetime.now():
        if not try_reconstruct_vault_from_db(active_vault_id):
            conn.close()
            return "<script>alert('🔒 Pehle 5 shares submit karke Vault UNLOCK karo, phir Disable Threshold karo!'); window.location.href='/dashboard';</script>"
        cache = UNLOCKED_TEAM_VAULTS.get(active_vault_id)

    f_team = Fernet(cache["key"])

    cursor.execute("SELECT id, encrypted_data FROM secrets WHERE vault_id=?", (active_vault_id,))
    for sid, enc in cursor.fetchall():
        try:
            raw = f_team.decrypt(enc.encode()).decode()
            old_enc = cipher.encrypt(raw.encode()).decode()
            cursor.execute("UPDATE secrets SET encrypted_data=? WHERE id=?", (old_enc, sid))
        except Exception:
            pass

    cursor.execute("SELECT id, encrypted_data FROM files WHERE vault_id=?", (active_vault_id,))
    for fid, blob in cursor.fetchall():
        try:
            raw = f_team.decrypt(blob)
            old_blob = cipher.encrypt(raw)
            cursor.execute("UPDATE files SET encrypted_data=? WHERE id=?", (old_blob, fid))
        except Exception:
            pass

    cursor.execute("DELETE FROM vault_threshold_shares WHERE vault_id=?", (active_vault_id,))
    cursor.execute(
        "UPDATE vaults SET threshold_enabled=0, threshold_unlocked=0, threshold_dek_verifier=NULL WHERE id=?",
        (active_vault_id,)
    )
    cursor.execute(
        "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'DISABLE THRESHOLD', ?, ?)",
        (active_vault_id, request.remote_addr, request.user_agent.string[:500],
         "Owner disabled Threshold Recovery & restored global encryption", session.get('vault_name'))
    )
    conn.commit()
    conn.close()
    lock_team_vault(active_vault_id)
    return redirect(url_for('dashboard'))


@app.route('/lock_threshold', methods=['POST'])
def lock_threshold():
    if 'vault_id' not in session or session.get('is_panic_session'):
        return redirect(url_for('login'))
    active_vault_id = get_active_vault_id()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT is_team_vault, team_owner_id FROM vaults WHERE id=?", (active_vault_id,))
    vr = cursor.fetchone()
    conn.close()
    if not vr or vr[0] != 1 or vr[1] != session['vault_id']:
        return "Only Team Owner can lock vault.", 403
    lock_team_vault(active_vault_id)
    return redirect(url_for('dashboard'))


@app.route('/dashboard')
def dashboard():
    if 'vault_id' not in session:
        return redirect(url_for('login'))

    is_panic_session = session.get('is_panic_session', False)

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT is_2fa_enabled, shared_vault_id FROM vaults WHERE id=?", (session['vault_id'],))
    user_data = cursor.fetchone()
    user_2fa_status = user_data[0] if user_data else 0
    joined_team_id = user_data[1] if user_data else None

    cursor.execute("SELECT id FROM vaults WHERE is_team_vault=1 AND team_owner_id=?", (session['vault_id'],))
    trow = cursor.fetchone()
    owned_team_id = trow[0] if trow else None

    if not is_panic_session and not session.get('is_master') and not joined_team_id and not owned_team_id:
        cursor.execute("SELECT threshold_enabled FROM vaults WHERE id=?", (session['vault_id'],))
        tr = cursor.fetchone()
        cursor.execute("SELECT 1 FROM vaults WHERE shared_vault_id=? LIMIT 1", (session['vault_id'],))
        has_legacy_guests = cursor.fetchone() is not None
        if (tr and tr[0] == 1) or has_legacy_guests:
            conn.close()
            owned_team_id = ensure_team_vault(session['vault_id'])
            conn = get_db()
            cursor = conn.cursor()

    has_team = bool(joined_team_id or owned_team_id)
    has_joined_team = bool(joined_team_id)
    in_personal_mode = session.get('personal_mode', False)
    if not has_team or is_panic_session:
        in_personal_mode = True

    active_vault_id = get_active_vault_id()
    invite_link = request.args.get('invite_link')

    if active_vault_id and not is_panic_session and not in_personal_mode:
        try_reconstruct_vault_from_db(active_vault_id)

    is_guest = False
    is_team_owner = False
    is_vault_owner = False
    if not is_panic_session and not session.get('is_master'):
        if in_personal_mode:
            is_vault_owner = True
        else:
            if joined_team_id and active_vault_id == joined_team_id:
                is_guest = True
            elif owned_team_id and active_vault_id == owned_team_id:
                is_team_owner = True
                is_vault_owner = True
            else:
                in_personal_mode = True
                is_vault_owner = True

    cursor.execute("SELECT vault_name FROM vaults WHERE id=?", (active_vault_id,))
    av_row = cursor.fetchone()
    active_vault_name = av_row[0] if av_row else session.get('vault_name', 'Unknown')

    if session.get('is_master') or is_panic_session:
        owner_name = session.get('vault_name', 'Super Admin')
    elif in_personal_mode:
        cursor.execute("SELECT vault_name FROM vaults WHERE id=?", (session['vault_id'],))
        r = cursor.fetchone()
        owner_name = r[0] if r else session.get('vault_name')
    else:
        cursor.execute(
            "SELECT v2.vault_name FROM vaults t JOIN vaults v2 ON t.team_owner_id=v2.id WHERE t.id=?",
            (active_vault_id,)
        )
        r = cursor.fetchone()
        owner_name = r[0] if r else session.get('vault_name')

    has_panic_password = False
    if not is_panic_session:
        cursor.execute("SELECT panic_password_hash FROM vaults WHERE id=?", (session['vault_id'],))
        pr = cursor.fetchone()
        has_panic_password = bool(pr and pr[0])

    real_uid_for_panic_email = session.get('real_vault_id') if is_panic_session else session['vault_id']
    cursor.execute("SELECT panic_email FROM vaults WHERE id=?", (real_uid_for_panic_email,))
    pe_row = cursor.fetchone()
    panic_email = pe_row[0] if (pe_row and pe_row[0]) else ""

    team_members = []
    if is_team_owner and active_vault_id:
        cursor.execute("SELECT id, vault_name, username FROM vaults WHERE shared_vault_id=?", (active_vault_id,))
        team_members = cursor.fetchall()

    threshold_enabled = 0
    vault_locked = False
    threshold_unlocked = 0
    threshold_shares = []
    my_share = None
    submitted_count = 0

    if not in_personal_mode and not is_panic_session and active_vault_id:
        cursor.execute("SELECT threshold_enabled FROM vaults WHERE id=?", (active_vault_id,))
        tr2 = cursor.fetchone()
        threshold_enabled = tr2[0] if tr2 else 0
        vault_locked = is_vault_locked(active_vault_id)
        threshold_unlocked = 1 if (threshold_enabled == 1 and not vault_locked) else 0

        cursor.execute(
            "SELECT id, share_index, guardian_name, guardian_vault_id, is_submitted, share_code "
            "FROM vault_threshold_shares WHERE vault_id=? ORDER BY share_index",
            (active_vault_id,)
        )
        threshold_shares = cursor.fetchall()
        submitted_count = sum(1 for s in threshold_shares if s[4] == 1)

        cursor.execute(
            "SELECT id, share_index, share_code, is_submitted "
            "FROM vault_threshold_shares WHERE vault_id=? AND guardian_vault_id=? LIMIT 1",
            (active_vault_id, session['vault_id'])
        )
        my_share = cursor.fetchone()

    if vault_locked and not session.get('is_master') and not is_panic_session:
        all_secrets = []
        all_files = []
    else:
        if session.get('is_master') and not is_panic_session:
            cursor.execute(
                "SELECT secrets.id, vaults.vault_name, secrets.service_name, secrets.category, secrets.created_by "
                "FROM secrets JOIN vaults ON secrets.vault_id = vaults.id WHERE vaults.is_decoy=0"
            )
        else:
            cursor.execute(
                "SELECT id, service_name, category, encrypted_data, created_by FROM secrets WHERE vault_id=?",
                (active_vault_id,)
            )
        all_secrets = cursor.fetchall()

        if session.get('is_master') and not is_panic_session:
            cursor.execute(
                "SELECT files.id, vaults.vault_name, files.filename, COALESCE(files.uploaded_by, 'Unknown') "
                "FROM files JOIN vaults ON files.vault_id = vaults.id WHERE vaults.is_decoy=0"
            )
        else:
            cursor.execute(
                "SELECT id, filename, COALESCE(uploaded_by, 'Unknown') FROM files WHERE vault_id=?",
                (active_vault_id,)
            )
        all_files = cursor.fetchall()

    all_users = []
    if session.get('is_master') and not is_panic_session:
        cursor.execute("SELECT id, vault_name, username FROM vaults WHERE is_master=0 AND is_decoy=0 AND is_team_vault=0")
        all_users = cursor.fetchall()

    if is_panic_session:
        logs = []
    elif session.get('is_master'):
        cursor.execute(
            "SELECT COALESCE(audit_logs.actor_name, vaults.vault_name), audit_logs.ip_address, "
            "audit_logs.login_time, audit_logs.action, audit_logs.details "
            "FROM audit_logs LEFT JOIN vaults ON audit_logs.vault_id = vaults.id "
            "ORDER BY audit_logs.login_time DESC LIMIT 15"
        )
        logs = cursor.fetchall()
    elif in_personal_mode:
        cursor.execute(
            "SELECT COALESCE(audit_logs.actor_name, vaults.vault_name), audit_logs.ip_address, "
            "audit_logs.login_time, audit_logs.action, audit_logs.details "
            "FROM audit_logs LEFT JOIN vaults ON audit_logs.vault_id = vaults.id "
            "WHERE audit_logs.vault_id=? ORDER BY audit_logs.login_time DESC LIMIT 15",
            (session['vault_id'],)
        )
        logs = cursor.fetchall()
    else:
        cursor.execute(
            "SELECT COALESCE(audit_logs.actor_name, vaults.vault_name), audit_logs.ip_address, "
            "audit_logs.login_time, audit_logs.action, audit_logs.details "
            "FROM audit_logs LEFT JOIN vaults ON audit_logs.vault_id = vaults.id "
            "WHERE audit_logs.vault_id=? OR audit_logs.vault_id IN "
            "(SELECT id FROM vaults WHERE shared_vault_id=?) "
            "ORDER BY audit_logs.login_time DESC LIMIT 15",
            (active_vault_id, active_vault_id)
        )
        logs = cursor.fetchall()

    conn.close()
    return render_template(
        'dashboard.html',
        secrets=all_secrets,
        files=all_files,
        is_master=session.get('is_master') if not is_panic_session else False,
        all_users=all_users,
        user_2fa_status=user_2fa_status,
        invite_link=invite_link,
        is_guest=is_guest,
        has_team=has_team,
        has_joined_team=has_joined_team,
        in_personal_mode=in_personal_mode,
        owner_name=owner_name,
        active_vault_name=active_vault_name,
        logs=logs,
        team_members=team_members,
        is_team_owner=is_team_owner,
        is_vault_owner=is_vault_owner,
        threshold_enabled=threshold_enabled,
        threshold_unlocked=threshold_unlocked,
        vault_locked=vault_locked,
        threshold_shares=threshold_shares,
        my_share=my_share,
        submitted_count=submitted_count,
        current_vault_name=session.get('vault_name'),
        is_panic_session=is_panic_session,
        has_panic_password=has_panic_password,
        panic_email=panic_email
    )


@app.route('/add_secret', methods=['POST'])
def add_secret():
    if 'vault_id' not in session:
        return redirect(url_for('login'))
    active_vault_id = get_active_vault_id()

    v_cipher = get_vault_cipher_for_id(active_vault_id)
    if v_cipher is None:
        return "<script>alert('🔒 Team Vault is locked by (5,7) Threshold!'); window.location.href='/dashboard';</script>"

    service = request.form['service_name'].strip()
    category = request.form['category'].strip()
    raw_secret = request.form['secret'].strip()

    try:
        parsed = json.loads(raw_secret)
        if isinstance(parsed, dict):
            record = parsed
        else:
            record = {"raw": raw_secret}
    except Exception:
        record = {"raw": raw_secret}

    record.setdefault("version", 1)
    record.setdefault("type", category)
    record.setdefault("title", service)
    record["created_at"] = datetime.utcnow().isoformat() + "Z"

    encrypted_data = v_cipher.encrypt(json.dumps(record, ensure_ascii=False).encode()).decode()
    created_by = session.get('vault_name', 'Unknown')

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO secrets (vault_id, service_name, category, encrypted_data, created_by) VALUES (?, ?, ?, ?, ?)",
        (active_vault_id, service, category, encrypted_data, created_by)
    )
    if not session.get('is_panic_session'):
        cursor.execute(
            "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'ADD SECRET', ?, ?)",
            (active_vault_id, request.remote_addr, request.user_agent.string[:500],
             f"{service} ({category}) by {created_by}", created_by)
        )
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))


def _decrypt_secret_payload(enc_data, v_cipher):
    plain = v_cipher.decrypt(enc_data.encode()).decode()
    try:
        rec = json.loads(plain)
        if not isinstance(rec, dict):
            rec = {"raw": plain}
    except Exception:
        rec = {"raw": plain}
    return rec, plain


@app.route('/get_secret/<int:secret_id>')
def get_secret(secret_id):
    if 'vault_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    active_vault_id = get_active_vault_id()
    conn = get_db()
    cursor = conn.cursor()

    if session.get('is_master') and not session.get('is_panic_session'):
        cursor.execute("SELECT vault_id, encrypted_data FROM secrets WHERE id=?", (secret_id,))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return jsonify({"error": "Not found"}), 404
        target_vault_id, enc_data = row
    else:
        cursor.execute("SELECT encrypted_data FROM secrets WHERE id=? AND vault_id=?", (secret_id, active_vault_id))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return jsonify({"error": "Not found"}), 404
        target_vault_id = active_vault_id
        enc_data = row[0]
    conn.close()

    v_cipher = get_vault_cipher_for_id(target_vault_id)
    if v_cipher is None:
        return jsonify({"error": "🔒 Vault locked by (5,7) Threshold. 5 guardian shares required."}), 423

    try:
        record, plain = _decrypt_secret_payload(enc_data, v_cipher)
    except InvalidToken:
        return jsonify({"error": "Decryption failed. Vault key mismatch."}), 500

    if "raw" in record and isinstance(record["raw"], str):
        raw = record["raw"]
        parsed_fields = {}
        for line in raw.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                parsed_fields[k.strip()] = v.strip()
        if parsed_fields:
            record["parsed"] = parsed_fields

    return jsonify({"secret": plain, "record": record})


@app.route('/get_totp/<int:secret_id>')
def get_totp(secret_id):
    if 'vault_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    active_vault_id = get_active_vault_id()
    conn = get_db()
    cursor = conn.cursor()

    if session.get('is_master') and not session.get('is_panic_session'):
        cursor.execute("SELECT vault_id, encrypted_data FROM secrets WHERE id=?", (secret_id,))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return jsonify({"error": "Not found"}), 404
        target_vault_id, enc_data = row
    else:
        cursor.execute("SELECT encrypted_data FROM secrets WHERE id=? AND vault_id=?", (secret_id, active_vault_id))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return jsonify({"error": "Secret not found"}), 404
        target_vault_id = active_vault_id
        enc_data = row[0]
    conn.close()

    v_cipher = get_vault_cipher_for_id(target_vault_id)
    if v_cipher is None:
        return jsonify({"error": "🔒 Vault locked"}), 423

    try:
        record, plain = _decrypt_secret_payload(enc_data, v_cipher)
        secret_key = record.get("secret", "")
        if not secret_key:
            for line in plain.splitlines():
                low = line.lower()
                if low.startswith("secret key:") or low.startswith("secret:"):
                    secret_key = line.split(":", 1)[1].strip()
                    break
        if not secret_key:
            secret_key = plain.strip()

        if secret_key.startswith('otpauth://'):
            totp = pyotp.parse_uri(secret_key)
        else:
            totp = pyotp.TOTP(secret_key)
        return jsonify({"code": totp.now()})
    except Exception:
        return jsonify({"error": "Invalid Key format."}), 400


@app.route('/create_burn/<int:secret_id>')
def create_burn(secret_id):
    if 'vault_id' not in session:
        return redirect(url_for('login'))
    active_vault_id = get_active_vault_id()

    if get_vault_cipher_for_id(active_vault_id) is None:
        return "<script>alert('🔒 Vault locked by Threshold!'); window.location.href='/dashboard';</script>"

    conn = get_db()
    cursor = conn.cursor()
    if session.get('is_master') and not session.get('is_panic_session'):
        cursor.execute("SELECT id FROM secrets WHERE id=?", (secret_id,))
    else:
        cursor.execute("SELECT id FROM secrets WHERE id=? AND vault_id=?", (secret_id, active_vault_id))
    if not cursor.fetchone():
        conn.close()
        return "Secret not found or access denied.", 404

    link_hash = uuid.uuid4().hex
    cursor.execute("INSERT INTO burn_links (secret_id, link_hash) VALUES (?, ?)", (secret_id, link_hash))
    conn.commit()
    conn.close()
    burn_url = url_for('view_burn', link_hash=link_hash, _external=True)
    return (
        f"<div style='background:#050a14; color:#00ff41; font-family:monospace; padding:50px; height:100vh;'>"
        f"<h2>🔥 BURN LINK GENERATED!</h2><p>Share this link securely:</p>"
        f"<a href='{burn_url}' style='color:#00ffff; font-size:18px;'>{burn_url}</a><br><br>"
        f"<p style='color:#ff003c;'>Note: This link will self-destruct after one view.</p><br>"
        f"<a href='/dashboard' style='color:white;'>⬅ Back to Vault</a></div>"
    )


@app.route('/burn/<link_hash>')
def view_burn(link_hash):
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("UPDATE burn_links SET is_used=1 WHERE link_hash=? AND is_used=0", (link_hash,))
    if cursor.rowcount == 0:
        conn.commit()
        conn.close()
        return "<h2 style='color:red; text-align:center; margin-top:50px;'>❌ This link is invalid or has already been destroyed!</h2>"
    conn.commit()

    cursor.execute("SELECT secret_id FROM burn_links WHERE link_hash=?", (link_hash,))
    link = cursor.fetchone()
    if not link:
        conn.close()
        return "Secret not found."

    cursor.execute("SELECT vault_id, encrypted_data FROM secrets WHERE id=?", (link[0],))
    secret = cursor.fetchone()
    if not secret:
        conn.close()
        return "Secret not found."

    target_vault_id, enc_data = secret
    conn.close()

    v_cipher = get_vault_cipher_for_id(target_vault_id)
    if v_cipher is None:
        return "<h2 style='color:orange; text-align:center; margin-top:50px;'>🔒 Team Vault locked by Threshold.</h2>"

    try:
        record, plain = _decrypt_secret_payload(enc_data, v_cipher)
    except InvalidToken:
        return "<h2 style='color:red; text-align:center; margin-top:50px;'>❌ Decryption failed.</h2>"

    if "raw" in record and len(record) <= 3:
        display = record.get("raw", plain)
    else:
        display = json.dumps(record, indent=2, ensure_ascii=False)

    safe_display = html.escape(display)
    return (
        f"<div style='font-family:monospace; padding:50px; background:#111; color:#0f0; min-height:100vh;'>"
        f"<h2>🔐 BURN AFTER READ SECRET</h2><br>"
        f"<pre style='font-size:16px; background:#000; padding:20px; border:1px solid #0f0; white-space:pre-wrap;'>{safe_display}</pre>"
        f"<br><p style='color:red;'>Data successfully destroyed from servers.</p></div>"
    )


@app.route('/upload_file', methods=['POST'])
def upload_file():
    if 'vault_id' not in session:
        return redirect(url_for('login'))
    active_vault_id = get_active_vault_id()

    v_cipher = get_vault_cipher_for_id(active_vault_id)
    if v_cipher is None:
        return "<script>alert('🔒 Team Vault is locked.'); window.location.href='/dashboard';</script>"

    file = request.files['file']
    if file.filename == '':
        return "No selected file"

    encrypted_blob = v_cipher.encrypt(file.read())
    uploaded_by = session.get('vault_name', 'Unknown')

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO files (vault_id, filename, encrypted_data, uploaded_by) VALUES (?, ?, ?, ?)",
        (active_vault_id, file.filename, encrypted_blob, uploaded_by)
    )
    if not session.get('is_panic_session'):
        cursor.execute(
            "INSERT INTO audit_logs (vault_id, ip_address, user_agent, action, details, actor_name) VALUES (?, ?, ?, 'UPLOAD FILE', ?, ?)",
            (active_vault_id, request.remote_addr, request.user_agent.string[:500],
             f"{file.filename} (by {uploaded_by})", uploaded_by)
        )
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))


@app.route('/download_file/<int:file_id>')
def download_file(file_id):
    if 'vault_id' not in session:
        return redirect(url_for('login'))
    active_vault_id = get_active_vault_id()
    conn = get_db()
    cursor = conn.cursor()

    if session.get('is_master') and not session.get('is_panic_session'):
        cursor.execute("SELECT vault_id, filename, encrypted_data FROM files WHERE id=?", (file_id,))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return "404 - File Not Found!"
        target_vault_id, filename, enc_blob = row
    else:
        cursor.execute("SELECT filename, encrypted_data FROM files WHERE id=? AND vault_id=?", (file_id, active_vault_id))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return "404 - File Not Found!"
        target_vault_id = active_vault_id
        filename, enc_blob = row
    conn.close()

    v_cipher = get_vault_cipher_for_id(target_vault_id)
    if v_cipher is None:
        return "<h2 style='color:orange; text-align:center; margin-top:50px;'>🔒 Team Vault locked by Threshold.</h2>"

    try:
        raw = v_cipher.decrypt(enc_blob)
    except InvalidToken:
        return "<h2 style='color:red; text-align:center; margin-top:50px;'>❌ Decryption failed.</h2>"

    return send_file(io.BytesIO(raw), download_name=filename, as_attachment=True)


@app.route('/audit')
def audit():
    if 'vault_id' not in session:
        return redirect(url_for('login'))
    active_vault_id = get_active_vault_id()

    v_cipher = get_vault_cipher_for_id(active_vault_id)
    if v_cipher is None:
        return "<script>alert('🔒 Team Vault is locked!'); window.location.href='/dashboard';</script>"

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT service_name, category, encrypted_data FROM secrets WHERE vault_id=?", (active_vault_id,))
    secrets = cursor.fetchall()
    conn.close()

    total, weak, strong, reused = 0, 0, 0, 0
    decrypted_passwords = []

    for sec in secrets:
        if sec[1] == 'Password':
            try:
                record, plain = _decrypt_secret_payload(sec[2], v_cipher)
                pw_only = record.get("password", "")
                if not pw_only and "raw" in record:
                    for line in record["raw"].splitlines():
                        low = line.lower()
                        if low.startswith("pass:") or low.startswith("password:"):
                            pw_only = line.split(":", 1)[1].strip()
                            break
                if pw_only:
                    decrypted_passwords.append(pw_only)
                    total += 1
                    if len(pw_only) < 8:
                        weak += 1
                    else:
                        strong += 1
            except Exception:
                pass

    for pwd in decrypted_passwords:
        if decrypted_passwords.count(pwd) > 1:
            reused += 1

    return render_template('audit.html', total=total, weak=weak, strong=strong, reused=reused)


@app.route('/view_user/<int:user_id>')
def view_user(user_id):
    if not session.get('is_master') or session.get('is_panic_session'):
        return "Access Denied!"
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT vault_name, username, is_2fa_enabled, created_at FROM vaults WHERE id=? AND is_master=0 AND is_decoy=0",
        (user_id,)
    )
    user_info = cursor.fetchone()
    if not user_info:
        conn.close()
        return "User not found"

    cursor.execute("SELECT id, service_name, category, encrypted_data, created_by FROM secrets WHERE vault_id=?", (user_id,))
    secrets = cursor.fetchall()
    cursor.execute("SELECT id, filename, COALESCE(uploaded_by, 'Unknown') FROM files WHERE vault_id=?", (user_id,))
    files = cursor.fetchall()
    cursor.execute(
        "SELECT COALESCE(actor_name, 'Activity'), ip_address, user_agent, login_time, action FROM audit_logs "
        "WHERE vault_id=? ORDER BY login_time DESC LIMIT 10",
        (user_id,)
    )
    logs = cursor.fetchall()
    conn.close()
    return render_template('user_detail.html', user_info=user_info, user_id=user_id, secrets=secrets, files=files, logs=logs)


@app.route('/delete_user/<int:user_id>', methods=['POST'])
def delete_user(user_id):
    if not session.get('is_master') or session.get('is_panic_session'):
        return "Access Denied!"
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM vaults WHERE is_team_vault=1 AND team_owner_id=?", (user_id,))
    team_rows = cursor.fetchall()
    for (tid,) in team_rows:
        cursor.execute("UPDATE vaults SET shared_vault_id=NULL WHERE shared_vault_id=?", (tid,))
        cursor.execute("DELETE FROM burn_links WHERE secret_id IN (SELECT id FROM secrets WHERE vault_id=?)", (tid,))
        cursor.execute("DELETE FROM secrets WHERE vault_id=?", (tid,))
        cursor.execute("DELETE FROM files WHERE vault_id=?", (tid,))
        cursor.execute("DELETE FROM audit_logs WHERE vault_id=?", (tid,))
        cursor.execute("DELETE FROM vault_threshold_shares WHERE vault_id=?", (tid,))
        cursor.execute("DELETE FROM invites WHERE owner_id=?", (tid,))
        cursor.execute("DELETE FROM vaults WHERE id=?", (tid,))

    cursor.execute("DELETE FROM invites WHERE owner_id=?", (user_id,))
    cursor.execute("DELETE FROM burn_links WHERE secret_id IN (SELECT id FROM secrets WHERE vault_id=?)", (user_id,))
    cursor.execute("DELETE FROM secrets WHERE vault_id=?", (user_id,))
    cursor.execute("DELETE FROM files WHERE vault_id=?", (user_id,))
    cursor.execute("DELETE FROM audit_logs WHERE vault_id=?", (user_id,))
    cursor.execute("DELETE FROM vaults WHERE id=? AND is_master=0", (user_id,))
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))


@app.route('/secret_vault')
def secret_vault():
    return render_template('secret_vault.html')


@app.route('/panic', methods=['POST'])
def panic_mode():
    if 'vault_id' not in session:
        return redirect(url_for('login'))

    conn = get_db()
    row = conn.execute("SELECT panic_email FROM vaults WHERE id=?", (session.get('vault_id'),)).fetchone()
    conn.close()
    user_panic_email = row[0] if (row and row[0]) else None

    trigger_panic_background(
        username=session.get('vault_name', 'Unknown'),
        vault_name=session.get('vault_name', 'Unknown'),
        reason="Manual Panic Button clicked!",
        client_ip=request.remote_addr,
        user_agent=request.user_agent.string,
        alert_email=user_panic_email
    )
    return redirect(url_for('dashboard'))


if __name__ == '__main__':
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug_mode)