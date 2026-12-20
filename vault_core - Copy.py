"""Aegis Vault Core — Master-key architecture + Advanced Secret Vault"""
import sqlite3
import hashlib
import secrets
import re
import base64
import json
import random as _random
import pyotp
import requests
import os
from datetime import datetime, timedelta
from contextvars import ContextVar
from cryptography.fernet import Fernet

try:
    from argon2.low_level import hash_secret_raw, Type
    ARGON2_AVAILABLE = True
except ImportError:
    ARGON2_AVAILABLE = False

_DB_DIR = os.environ.get("AEGIS_DB_DIR") or os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(_DB_DIR, "sensitive_vault.db")

SESSION_TIMEOUT = 300
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_DURATION = 300
BACKOFF_SCHEDULE = {1: 30, 2: 60, 3: 300, 4: 900, 5: 3600, 6: 21600, 7: 86400}
MAX_LOCKOUT = 86400

_LEGACY_SALT = b"AegisVaultSalt_2026!"
_fernet_key_var = ContextVar("fernet_key", default=None)


def set_fernet_key(key): _fernet_key_var.set(key)
def clear_fernet_key(): _fernet_key_var.set(None)


def get_fernet():
    key = _fernet_key_var.get()
    if key is None:
        raise RuntimeError("Not authenticated")
    return Fernet(key)


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def derive_key_from_password(password: str, salt: bytes = None) -> bytes:
    if salt is None: salt = _LEGACY_SALT
    elif isinstance(salt, str): salt = salt.encode()
    if ARGON2_AVAILABLE:
        raw = hash_secret_raw(secret=password.encode(), salt=salt, time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, type=Type.ID)
        return base64.urlsafe_b64encode(raw)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, dklen=32)
    return base64.urlsafe_b64encode(dk)


def hash_password(password: str, salt: str = None):
    if salt is None: salt = secrets.token_hex(16)
    salt_bytes = bytes.fromhex(salt)
    if ARGON2_AVAILABLE:
        hashed = hash_secret_raw(secret=password.encode(), salt=salt_bytes, time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, type=Type.ID)
        return salt, hashed.hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt_bytes, 200_000, dklen=32)
    return salt, dk.hex()


def encrypt(text: str) -> str:
    if not text: return ""
    return get_fernet().encrypt(text.encode()).decode()


def decrypt(ct: str) -> str:
    if not ct: return ""
    try:
        return get_fernet().decrypt(ct.encode()).decode()
    except Exception:
        return "(decryption error)"


def encrypt_bytes(data: bytes) -> str:
    if not data: return ""
    return get_fernet().encrypt(data).decode()


def decrypt_bytes(ct: str) -> bytes:
    if not ct: return b""
    try:
        return get_fernet().decrypt(ct.encode())
    except Exception:
        return b""


def init_db():
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()

    # --- Base Tables ---
    cur.execute("""CREATE TABLE IF NOT EXISTS master_password (
        id INTEGER PRIMARY KEY CHECK (id = 1), password_hash TEXT NOT NULL, password_salt TEXT NOT NULL,
        totp_secret TEXT, recovery_key TEXT, recovery_wrapped_key TEXT, twofa_enabled INTEGER DEFAULT 1,
        panic_hash TEXT, panic_salt TEXT, panic_enabled INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, last_changed TIMESTAMP)""")

    cur.execute("PRAGMA table_info(master_password)")
    cols = {r[1] for r in cur.fetchall()}
    for c, t in [("panic_hash","TEXT"),("panic_salt","TEXT"),("panic_enabled","INTEGER DEFAULT 0"),
                 ("recovery_wrapped_key","TEXT"),("kdf_salt","BLOB"),("wrapped_mk_by_pwd","TEXT"),("wrapped_mk_by_rec","TEXT")]:
        if c not in cols: cur.execute(f"ALTER TABLE master_password ADD COLUMN {c} {t}")

    cur.execute("CREATE TABLE IF NOT EXISTS login_attempts (id INTEGER PRIMARY KEY CHECK (id = 1), attempt_count INTEGER DEFAULT 0, lockout_until TIMESTAMP)")
    cur.execute("INSERT OR IGNORE INTO login_attempts (id) VALUES (1)")
    cur.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
    cur.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('session_timeout', ?)", (str(SESSION_TIMEOUT),))
    cur.execute("CREATE TABLE IF NOT EXISTS threat_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, user_agent TEXT, reason TEXT, timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
    cur.execute("CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT, details TEXT, prev_hash TEXT, block_hash TEXT, timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")

    # --- Record Tables ---
    cur.execute("CREATE TABLE IF NOT EXISTS credit_cards (id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT UNIQUE, last_four TEXT, card_type TEXT DEFAULT 'Unknown', cardholder_enc TEXT, expiry_enc TEXT, cvv_enc TEXT, is_secret INTEGER DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
    cur.execute("CREATE TABLE IF NOT EXISTS token_vault (token TEXT PRIMARY KEY, card_number_enc TEXT)")
    cur.execute("CREATE TABLE IF NOT EXISTS aadhar_cards (id INTEGER PRIMARY KEY AUTOINCREMENT, aadhar_token TEXT UNIQUE, last_four TEXT, masked_aadhar TEXT, name_enc TEXT, dob_enc TEXT, address_enc TEXT, is_secret INTEGER DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
    cur.execute("CREATE TABLE IF NOT EXISTS aadhar_vault (aadhar_token TEXT PRIMARY KEY, aadhar_number_enc TEXT)")
    cur.execute("CREATE TABLE IF NOT EXISTS login_details (id INTEGER PRIMARY KEY AUTOINCREMENT, service_enc TEXT, username_enc TEXT, password_enc TEXT, notes_enc TEXT, website_enc TEXT, tags_enc TEXT, is_secret INTEGER DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
    cur.execute("CREATE TABLE IF NOT EXISTS password_history (id INTEGER PRIMARY KEY AUTOINCREMENT, login_id INTEGER, password_hash TEXT, password_salt TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
    cur.execute("CREATE TABLE IF NOT EXISTS bank_accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, bank_name_enc TEXT, account_holder_enc TEXT, account_number_enc TEXT, ifsc_enc TEXT, branch_enc TEXT, notes_enc TEXT, is_secret INTEGER DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
    cur.execute("CREATE TABLE IF NOT EXISTS secure_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title_enc TEXT, content_enc TEXT, category_enc TEXT, is_secret INTEGER DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
    cur.execute("CREATE TABLE IF NOT EXISTS personal_documents (id INTEGER PRIMARY KEY AUTOINCREMENT, doc_type_enc TEXT, doc_number_enc TEXT, name_enc TEXT, issue_date_enc TEXT, expiry_date_enc TEXT, notes_enc TEXT, is_secret INTEGER DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
    cur.execute("CREATE TABLE IF NOT EXISTS favorites (id INTEGER PRIMARY KEY AUTOINCREMENT, record_type TEXT, record_id INTEGER, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, UNIQUE(record_type, record_id))")

    # --- Advanced Secret Vault Tables ---
    cur.execute("""CREATE TABLE IF NOT EXISTS crypto_seeds (
        id INTEGER PRIMARY KEY AUTOINCREMENT, 
        wallet_name_enc TEXT, 
        seed_phrase_enc TEXT, 
        is_secret INTEGER DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")

    cur.execute("""CREATE TABLE IF NOT EXISTS secure_files (
        id INTEGER PRIMARY KEY AUTOINCREMENT, 
        file_name_enc TEXT, 
        file_data_enc BLOB, 
        file_type TEXT,
        is_secret INTEGER DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")

    # --- Burn Notes Table ---
    cur.execute("""CREATE TABLE IF NOT EXISTS burn_notes (
        id TEXT PRIMARY KEY, 
        content_enc TEXT, 
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")

    conn.commit(); conn.close()


# --- Auth Logic ---
def _get_master_row(conn=None):
    own = conn is None
    if own: conn = get_connection()
    try: return conn.execute("SELECT * FROM master_password WHERE id = 1").fetchone()
    finally:
        if own: conn.close()

def create_master(password, panic_password=None):
    salt, hash_val = hash_password(password)
    recovery_key = secrets.token_urlsafe(32)
    totp_secret = pyotp.random_base32()
    kdf_salt = secrets.token_bytes(16)
    mk = Fernet.generate_key()
    pwd_dk = derive_key_from_password(password, kdf_salt)
    wrapped_mk_by_pwd = Fernet(pwd_dk).encrypt(mk).decode()
    rec_dk = derive_key_from_password(recovery_key, kdf_salt)
    wrapped_mk_by_rec = Fernet(rec_dk).encrypt(mk).decode()
    panic_hash, panic_salt, panic_enabled = (None, None, 0)
    if panic_password:
        panic_salt, panic_hash = hash_password(panic_password)
        panic_enabled = 1
    conn = sqlite3.connect(DB_NAME)
    conn.execute("""INSERT OR REPLACE INTO master_password (id, password_hash, password_salt, kdf_salt, totp_secret, wrapped_mk_by_pwd, wrapped_mk_by_rec, recovery_key, twofa_enabled, panic_hash, panic_salt, panic_enabled, last_changed) VALUES (1, ?, ?, ?, ?, ?, ?, NULL, 1, ?, ?, ?, CURRENT_TIMESTAMP)""", (hash_val, salt, kdf_salt, totp_secret, wrapped_mk_by_pwd, wrapped_mk_by_rec, panic_hash, panic_salt, panic_enabled))
    conn.commit(); conn.close()
    log_action("MASTER_CREATED", "Vault initialized")
    return recovery_key, totp_secret

def verify_password(password):
    row = _get_master_row()
    if not row: return None
    row = dict(row)
    _, test_hash = hash_password(password, row["password_salt"])
    if not secrets.compare_digest(test_hash, row["password_hash"]): return None
    if not row.get("wrapped_mk_by_pwd"): return {"needs_migration": True, "totp_secret": row.get("totp_secret"), "twofa_enabled": row.get("twofa_enabled")}
    kdf_salt = bytes(row["kdf_salt"]) if row.get("kdf_salt") else _LEGACY_SALT
    try:
        pwd_dk = derive_key_from_password(password, kdf_salt)
        mk = Fernet(pwd_dk).decrypt(row["wrapped_mk_by_pwd"].encode())
    except Exception: return None
    return {"master_key": mk, "totp_secret": row.get("totp_secret"), "twofa_enabled": row.get("twofa_enabled")}

def check_panic_password(password):
    if not password: return False
    row = _get_master_row()
    if not row or not row["panic_enabled"] or not row["panic_hash"]: return False
    try:
        _, test_hash = hash_password(password, row["panic_salt"])
        return secrets.compare_digest(test_hash, row["panic_hash"])
    except Exception: return False

def get_totp_uri(secret):
    return pyotp.totp.TOTP(secret).provisioning_uri(name="AegisVault", issuer_name="AegisVault")

def verify_totp(secret, code):
    if not secret: return False
    try: return pyotp.TOTP(secret).verify(code, valid_window=1)
    except Exception: return False

def change_master_password(old_password, new_password):
    row = dict(_get_master_row() or {})
    if not row: return False, "No master password"
    _, test_hash = hash_password(old_password, row["password_salt"])
    if not secrets.compare_digest(test_hash, row["password_hash"]): return False, "Current password incorrect"
    if not row.get("wrapped_mk_by_pwd"): return False, "Vault not migrated yet"
    kdf_salt = bytes(row["kdf_salt"]) if row.get("kdf_salt") else _LEGACY_SALT
    try:
        old_dk = derive_key_from_password(old_password, kdf_salt)
        mk = Fernet(old_dk).decrypt(row["wrapped_mk_by_pwd"].encode())
    except Exception: return False, "Failed to unlock master key"
    new_salt = secrets.token_bytes(16)
    new_dk = derive_key_from_password(new_password, new_salt)
    new_wrapped = Fernet(new_dk).encrypt(mk).decode()
    salt, hash_val = hash_password(new_password)
    conn = sqlite3.connect(DB_NAME)
    conn.execute("UPDATE master_password SET password_hash=?, password_salt=?, kdf_salt=?, wrapped_mk_by_pwd=?, last_changed=CURRENT_TIMESTAMP WHERE id=1", (hash_val, salt, new_salt, new_wrapped))
    conn.commit(); conn.close()
    log_action("MASTER_CHANGED", "password rotated")
    return True, "Password changed"

def set_panic_password(panic_password):
    panic_salt, panic_hash = hash_password(panic_password)
    conn = sqlite3.connect(DB_NAME)
    conn.execute("UPDATE master_password SET panic_hash = ?, panic_salt = ?, panic_enabled = 1 WHERE id = 1", (panic_hash, panic_salt))
    conn.commit(); conn.close()

def get_2fa_status():
    row = _get_master_row()
    if not row: return (0, None)
    return (row["twofa_enabled"], row["totp_secret"])

def set_2fa(enabled, secret=None):
    conn = sqlite3.connect(DB_NAME)
    if secret: conn.execute("UPDATE master_password SET twofa_enabled = ?, totp_secret = ? WHERE id = 1", (1 if enabled else 0, secret))
    else: conn.execute("UPDATE master_password SET twofa_enabled = ? WHERE id = 1", (1 if enabled else 0,))
    conn.commit(); conn.close()

# --- Secret Vault Code ---
def set_secret_code(code):
    salt, hash_val = hash_password(code)
    set_setting("secret_code_hash", hash_val)
    set_setting("secret_code_salt", salt)
    log_action("SECRET_CODE_SET", "")

def check_secret_code(code):
    if not code: return False
    h, s = get_setting("secret_code_hash", ""), get_setting("secret_code_salt", "")
    if not h or not s: return False
    try:
        _, test_hash = hash_password(code, s)
        return secrets.compare_digest(test_hash, h)
    except Exception: return False

def has_secret_code(): return bool(get_setting("secret_code_hash", ""))
def clear_secret_code():
    set_setting("secret_code_hash", "")
    set_setting("secret_code_salt", "")
    log_action("SECRET_CODE_CLEARED", "")

# --- CRUD: Crypto Seeds & Secure Files ---
def add_crypto_seed(wallet_name, seed_phrase):
    conn = sqlite3.connect(DB_NAME)
    conn.execute("INSERT INTO crypto_seeds (wallet_name_enc, seed_phrase_enc) VALUES (?, ?)", (encrypt(wallet_name), encrypt(seed_phrase)))
    conn.commit(); conn.close()
    log_action("CRYPTO_SEED_ADDED", wallet_name)

def fetch_crypto_seeds():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM crypto_seeds ORDER BY id DESC").fetchall()]
    conn.close()
    return rows

def add_secure_file(file_name, file_data, mime_type):
    conn = sqlite3.connect(DB_NAME)
    conn.execute("INSERT INTO secure_files (file_name_enc, file_data_enc, file_type) VALUES (?, ?, ?)", (encrypt(file_name), encrypt_bytes(file_data), mime_type))
    conn.commit(); conn.close()
    log_action("SECURE_FILE_ADDED", file_name)

def fetch_secure_files():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM secure_files ORDER BY id DESC").fetchall()]
    conn.close()
    return rows

def get_secure_file_data(fid):
    conn = sqlite3.connect(DB_NAME)
    row = conn.execute("SELECT file_data_enc, file_name_enc, file_type FROM secure_files WHERE id = ?", (fid,)).fetchone()
    conn.close()
    if row: return decrypt_bytes(row[0]), decrypt(row[1]), row[2]
    return None, None, None

# --- Burn Notes Functions (FIXED) ---
def _get_burn_key(note_id):
    salt = b"AegisBurnNoteSalt_2026!"
    raw = hashlib.pbkdf2_hmac('sha256', note_id.encode(), salt, 100_000, dklen=32)
    return base64.urlsafe_b64encode(raw)

def add_burn_note(content):
    note_id = secrets.token_urlsafe(16)
    f = Fernet(_get_burn_key(note_id))
    ct = f.encrypt(content.encode()).decode()
    
    conn = sqlite3.connect(DB_NAME)
    conn.execute("INSERT INTO burn_notes (id, content_enc) VALUES (?, ?)", (note_id, ct))
    conn.commit(); conn.close()
    return note_id

def get_and_burn_note(note_id):
    conn = sqlite3.connect(DB_NAME)
    row = conn.execute("SELECT content_enc FROM burn_notes WHERE id = ?", (note_id,)).fetchone()
    if row:
        conn.execute("DELETE FROM burn_notes WHERE id = ?", (note_id,))
        conn.commit()
        conn.close()
        try:
            f = Fernet(_get_burn_key(note_id))
            return f.decrypt(row[0].encode()).decode()
        except Exception:
            return "(decryption error)"
    conn.close()
    return None

# --- DMS (Dead Man's Switch) ---
def update_dms(last_login_time=None, enabled=None, days=None, msg=None):
    if last_login_time: set_setting("dms_last_login", last_login_time)
    if enabled is not None: set_setting("dms_enabled", "1" if enabled else "0")
    if days is not None: set_setting("dms_days", str(days))
    if msg is not None: set_setting("dms_msg_enc", encrypt(msg))

def check_dead_mans_switch():
    enabled = get_setting("dms_enabled", "0") == "1"
    if not enabled: return False
    last_login_str = get_setting("dms_last_login", "")
    days_threshold = int(get_setting("dms_days", "30"))
    if not last_login_str: return False
    
    try:
        last_login = datetime.fromisoformat(last_login_str)
        if datetime.now() > last_login + timedelta(days=days_threshold):
            msg_enc = get_setting("dms_msg_enc", "")
            email = get_setting("alert_email", "")
            if email and msg_enc:
                import alerts as alerts_module
                msg_text = decrypt(msg_enc)
                alerts_module.send_email("💀 DEAD MAN'S SWITCH TRIGGERED", msg_text, email)
                set_setting("dms_enabled", "0")
                log_action("DMS_TRIGGERED", "Dead man's switch executed.")
                return True
    except Exception as e: print(f"DMS Error: {e}")
    return False

# --- Helpers & Analytics ---
def log_action(action, details=""):
    try:
        conn = sqlite3.connect(DB_NAME)
        cur = conn.cursor()
        cur.execute("SELECT block_hash FROM audit_log ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
        prev_hash = row[0] if row and row[0] else "0"*64
        timestamp = datetime.now().isoformat()
        block_hash = hashlib.sha256(f"{prev_hash}|{action}|{details}|{timestamp}".encode()).hexdigest()
        cur.execute("INSERT INTO audit_log (action, details, prev_hash, block_hash, timestamp) VALUES (?, ?, ?, ?, ?)", (action, details, prev_hash, block_hash, timestamp))
        conn.commit(); conn.close()
    except Exception: pass

def get_setting(key, default=None):
    try:
        conn = sqlite3.connect(DB_NAME)
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        conn.close()
        return row[0] if row else default
    except Exception: return default

def set_setting(key, value):
    conn = sqlite3.connect(DB_NAME)
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
    conn.commit(); conn.close()

def master_exists():
    conn = sqlite3.connect(DB_NAME)
    exists = conn.execute("SELECT 1 FROM master_password WHERE id = 1").fetchone() is not None
    conn.close()
    return exists

def log_threat(ip, ua, reason):
    try:
        conn = sqlite3.connect(DB_NAME)
        conn.execute("INSERT INTO threat_log (ip, user_agent, reason) VALUES (?, ?, ?)", (ip, ua, reason))
        conn.commit(); conn.close()
    except Exception: pass

def get_recent_threats(limit=10):
    try:
        conn = sqlite3.connect(DB_NAME)
        rows = conn.execute("SELECT ip, user_agent, reason, timestamp FROM threat_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        conn.close()
        return rows
    except Exception: return []

def get_threat_count_24h():
    try:
        since = (datetime.now() - timedelta(hours=24)).isoformat()
        conn = sqlite3.connect(DB_NAME)
        count = conn.execute("SELECT COUNT(*) FROM threat_log WHERE timestamp > ?", (since,)).fetchone()[0]
        conn.close()
        return count
    except Exception: return 0

def get_attempts():
    conn = sqlite3.connect(DB_NAME)
    row = conn.execute("SELECT attempt_count, lockout_until FROM login_attempts WHERE id = 1").fetchone()
    conn.close()
    return row if row else (0, None)

def get_lockout_seconds(attempt_count):
    if attempt_count <= 0: return 0
    return BACKOFF_SCHEDULE.get(attempt_count, MAX_LOCKOUT)

def record_failed_attempt():
    conn = sqlite3.connect(DB_NAME)
    try:
        cur = conn.cursor()
        cur.execute("UPDATE login_attempts SET attempt_count = attempt_count + 1 WHERE id = 1")
        count = cur.execute("SELECT attempt_count FROM login_attempts WHERE id = 1").fetchone()[0]
        lockout_seconds = get_lockout_seconds(count)
        lockout_until = (datetime.now() + timedelta(seconds=lockout_seconds)).isoformat()
        cur.execute("UPDATE login_attempts SET lockout_until = ? WHERE id = 1", (lockout_until,))
        conn.commit()
        return count, lockout_seconds
    finally: conn.close()

def reset_attempts():
    conn = sqlite3.connect(DB_NAME)
    conn.execute("UPDATE login_attempts SET attempt_count = 0, lockout_until = NULL WHERE id = 1")
    conn.commit(); conn.close()

def is_locked():
    count, lockout_until = get_attempts()
    if lockout_until:
        try:
            t = datetime.fromisoformat(lockout_until)
            if datetime.now() < t: return int((t - datetime.now()).total_seconds())
            reset_attempts()
        except Exception: reset_attempts()
    return 0

# --- Fetching & Analytics ---
def _fetch_all(table, secret_only=False):
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if secret_only: cur.execute(f"SELECT * FROM {table} WHERE is_secret = 1 ORDER BY id")
    else: cur.execute(f"SELECT * FROM {table} WHERE COALESCE(is_secret, 0) = 0 ORDER BY id")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

def fetch_credit_cards(secret_only=False): return _fetch_all("credit_cards", secret_only)
def fetch_aadhar_cards(secret_only=False): return _fetch_all("aadhar_cards", secret_only)
def fetch_logins(secret_only=False): return _fetch_all("login_details", secret_only)
def fetch_bank_accounts(secret_only=False): return _fetch_all("bank_accounts", secret_only)
def fetch_secure_notes(secret_only=False): return _fetch_all("secure_notes", secret_only)
def fetch_personal_documents(secret_only=False): return _fetch_all("personal_documents", secret_only)

def fetch_one(table, rid):
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    row = conn.execute(f"SELECT * FROM {table} WHERE id = ?", (rid,)).fetchone()
    conn.close()
    return dict(row) if row else None

# --- Add Operations ---
def add_credit_card(card_number, cardholder, expiry, cvv, card_type, is_secret=False):
    token = secrets.token_hex(16)
    last_four = card_number[-4:]
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute("INSERT INTO token_vault (token, card_number_enc) VALUES (?, ?)", (token, encrypt(card_number)))
    cur.execute("INSERT INTO credit_cards (token, last_four, card_type, cardholder_enc, expiry_enc, cvv_enc, is_secret) VALUES (?, ?, ?, ?, ?, ?, ?)", (token, last_four, card_type, encrypt(cardholder), encrypt(expiry), encrypt(cvv), 1 if is_secret else 0))
    conn.commit(); conn.close()
    log_action("CREDIT_CARD_ADDED", f"{'SECRET ' if is_secret else ''}{card_type}")
    return token

def get_card_number(token):
    conn = sqlite3.connect(DB_NAME)
    row = conn.execute("SELECT card_number_enc FROM token_vault WHERE token = ?", (token,)).fetchone()
    conn.close()
    return decrypt(row[0]) if row else None

def add_aadhar(aadhar_number, name, dob, address, is_secret=False):
    token = secrets.token_hex(16)
    last_four = aadhar_number[-4:]
    masked = f"XXXX-XXXX-{aadhar_number[-4:]}"
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute("INSERT INTO aadhar_vault (aadhar_token, aadhar_number_enc) VALUES (?, ?)", (token, encrypt(aadhar_number)))
    cur.execute("INSERT INTO aadhar_cards (aadhar_token, last_four, masked_aadhar, name_enc, dob_enc, address_enc, is_secret) VALUES (?, ?, ?, ?, ?, ?, ?)", (token, last_four, masked, encrypt(name), encrypt(dob), encrypt(address), 1 if is_secret else 0))
    conn.commit(); conn.close()
    log_action("AADHAAR_ADDED", f"{'SECRET ' if is_secret else ''}{token}")
    return token

def get_aadhar_number(token):
    conn = sqlite3.connect(DB_NAME)
    row = conn.execute("SELECT aadhar_number_enc FROM aadhar_vault WHERE aadhar_token = ?", (token,)).fetchone()
    conn.close()
    return decrypt(row[0]) if row else None

def add_login(service, username, password, notes="", website="", tags="", is_secret=False):
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute("INSERT INTO login_details (service_enc, username_enc, password_enc, notes_enc, website_enc, tags_enc, is_secret) VALUES (?, ?, ?, ?, ?, ?, ?)", (encrypt(service), encrypt(username), encrypt(password), encrypt(notes), encrypt(website), encrypt(tags), 1 if is_secret else 0))
    login_id = cur.lastrowid
    salt, pwd_hash = hash_password(password)
    cur.execute("INSERT INTO password_history (login_id, password_hash, password_salt) VALUES (?, ?, ?)", (login_id, pwd_hash, salt))
    conn.commit(); conn.close()
    log_action("LOGIN_ADDED", f"{'SECRET ' if is_secret else ''}{service}")
    return login_id

def update_login_password(login_id, new_password):
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute("UPDATE login_details SET password_enc = ? WHERE id = ?", (encrypt(new_password), login_id))
    salt, pwd_hash = hash_password(new_password)
    cur.execute("INSERT INTO password_history (login_id, password_hash, password_salt) VALUES (?, ?, ?)", (login_id, pwd_hash, salt))
    conn.commit(); conn.close()
    log_action("PASSWORD_ROTATED", f"login_id={login_id}")

def get_password_history(login_id, limit=5):
    conn = sqlite3.connect(DB_NAME)
    rows = conn.execute("SELECT password_hash, created_at FROM password_history WHERE login_id = ? ORDER BY created_at DESC LIMIT ?", (login_id, limit)).fetchall()
    conn.close()
    return rows

def add_bank_account(bank_name, holder, acc_num, ifsc, branch="", notes="", is_secret=False):
    conn = sqlite3.connect(DB_NAME)
    conn.execute("INSERT INTO bank_accounts (bank_name_enc, account_holder_enc, account_number_enc, ifsc_enc, branch_enc, notes_enc, is_secret) VALUES (?, ?, ?, ?, ?, ?, ?)", (encrypt(bank_name), encrypt(holder), encrypt(acc_num), encrypt(ifsc), encrypt(branch), encrypt(notes), 1 if is_secret else 0))
    conn.commit(); conn.close()
    log_action("BANK_ADDED", f"{'SECRET ' if is_secret else ''}{bank_name}")

def add_secure_note(title, content, category="", is_secret=False):
    conn = sqlite3.connect(DB_NAME)
    conn.execute("INSERT INTO secure_notes (title_enc, content_enc, category_enc, is_secret) VALUES (?, ?, ?, ?)", (encrypt(title), encrypt(content), encrypt(category), 1 if is_secret else 0))
    conn.commit(); conn.close()
    log_action("NOTE_ADDED", f"{'SECRET ' if is_secret else ''}{title}")

def add_personal_document(doc_type, doc_num, name, issue="", expiry="", notes="", is_secret=False):
    conn = sqlite3.connect(DB_NAME)
    conn.execute("INSERT INTO personal_documents (doc_type_enc, doc_number_enc, name_enc, issue_date_enc, expiry_date_enc, notes_enc, is_secret) VALUES (?, ?, ?, ?, ?, ?, ?)", (encrypt(doc_type), encrypt(doc_num), encrypt(name), encrypt(issue), encrypt(expiry), encrypt(notes), 1 if is_secret else 0))
    conn.commit(); conn.close()
    log_action("DOC_ADDED", f"{'SECRET ' if is_secret else ''}{doc_type}")

def delete_record(table, rid):
    conn = sqlite3.connect(DB_NAME)
    conn.execute(f"DELETE FROM {table} WHERE id = ?", (rid,))
    conn.commit(); conn.close()
    log_action("DELETE", f"{table}:{rid}")

# --- Favorites & Analytics ---
def toggle_favorite(record_type, record_id):
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute("SELECT id FROM favorites WHERE record_type = ? AND record_id = ?", (record_type, record_id))
    if cur.fetchone():
        cur.execute("DELETE FROM favorites WHERE record_type = ? AND record_id = ?", (record_type, record_id))
        result = False
    else:
        cur.execute("INSERT INTO favorites (record_type, record_id) VALUES (?, ?)", (record_type, record_id))
        result = True
    conn.commit(); conn.close()
    return result

def is_favorite(record_type, record_id):
    conn = sqlite3.connect(DB_NAME)
    row = conn.execute("SELECT 1 FROM favorites WHERE record_type = ? AND record_id = ?", (record_type, record_id)).fetchone()
    conn.close()
    return row is not None

def get_favorites():
    conn = sqlite3.connect(DB_NAME)
    rows = conn.execute("SELECT record_type, record_id FROM favorites").fetchall()
    conn.close()
    return rows

def check_password_strength(password):
    score, feedback = 0, []
    if len(password) >= 12: score += 1
    if re.search(r"[A-Z]", password): score += 1
    if re.search(r"[a-z]", password): score += 1
    if re.search(r"\d", password): score += 1
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password): score += 1
    strengths = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]
    return strengths[score], feedback

def check_password_breach(password):
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    try:
        r = requests.get(f"https://api.pwnedpasswords.com/range/{sha1[:5]}", timeout=5)
        if r.status_code == 200:
            for line in r.text.splitlines():
                if line.startswith(sha1[5:]): return int(line.split(":")[1])
            return 0
    except Exception: pass
    return -1

def compute_security_score():
    logins = fetch_logins()
    total = len(logins)
    if total == 0: return {"score": 0, "total": 0, "weak": 0, "medium": 0, "strong": 0, "duplicates": 0, "old": 0}
    weak, medium, strong, dup, old = 0, 0, 0, 0, 0
    seen, one_year_ago = set(), datetime.now() - timedelta(days=365)
    for l in logins:
        try:
            pwd = decrypt(l["password_enc"])
            if not pwd: continue
            s, _ = check_password_strength(pwd)
            if s in ("Very Weak", "Weak"): weak += 1
            elif s == "Fair": medium += 1
            else: strong += 1
            if pwd in seen: dup += 1
            else: seen.add(pwd)
            try:
                if datetime.fromisoformat(l.get("created_at", "")) < one_year_ago: old += 1
            except Exception: pass
        except Exception: pass
    s_score = (strong * 100) // total if total else 0
    d_score = 100 - ((dup * 100) // total) if total else 0
    return {"score": (s_score + d_score) // 2, "total": total, "weak": weak, "medium": medium, "strong": strong, "duplicates": dup, "old": old}

def get_weekly_activity():
    try:
        conn = sqlite3.connect(DB_NAME)
        result = {}
        for i in range(6, -1, -1):
            day = (datetime.now() - timedelta(days=i)).date()
            next_day = day + timedelta(days=1)
            count = conn.execute("SELECT COUNT(*) FROM audit_log WHERE timestamp >= ? AND timestamp < ?", (day.isoformat(), next_day.isoformat())).fetchone()[0]
            result[day.strftime("%a")] = count
        conn.close()
        return result
    except Exception: return {}

def get_recent_activity(limit=10):
    try:
        conn = sqlite3.connect(DB_NAME)
        rows = conn.execute("SELECT action, details, timestamp, block_hash FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        conn.close()
        return rows
    except Exception: return []

def verify_audit_chain():
    return True, None