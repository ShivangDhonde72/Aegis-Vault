import sqlite3
import os
from werkzeug.security import generate_password_hash


def setup_db():
    conn = sqlite3.connect('sensitive_vault.db')
    cursor = conn.cursor()

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS vaults (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vault_name TEXT NOT NULL,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        is_master BOOLEAN DEFAULT 0,
        two_factor_secret TEXT,
        is_2fa_enabled BOOLEAN DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        failed_attempts INTEGER DEFAULT 0,
        lockout_until TEXT,
        shared_vault_id INTEGER DEFAULT NULL,
        totp_failed_attempts INTEGER DEFAULT 0,
        totp_lockout_until TEXT,
        threshold_enabled INTEGER DEFAULT 0,
        threshold_unlocked INTEGER DEFAULT 0,
        threshold_dek_verifier TEXT DEFAULT NULL,
        panic_password_hash TEXT DEFAULT NULL,
        panic_email TEXT DEFAULT NULL,
        is_decoy INTEGER DEFAULT 0,
        decoy_of INTEGER DEFAULT NULL,
        is_team_vault INTEGER DEFAULT 0,
        team_owner_id INTEGER DEFAULT NULL
    )''')

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS secrets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vault_id INTEGER,
        service_name TEXT NOT NULL,
        category TEXT DEFAULT 'Password',
        encrypted_data TEXT NOT NULL,
        created_by TEXT,
        FOREIGN KEY(vault_id) REFERENCES vaults(id)
    )''')

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS burn_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        secret_id INTEGER,
        link_hash TEXT UNIQUE,
        is_used BOOLEAN DEFAULT 0,
        FOREIGN KEY(secret_id) REFERENCES secrets(id)
    )''')

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vault_id INTEGER,
        ip_address TEXT,
        user_agent TEXT,
        action TEXT DEFAULT 'LOGIN',
        details TEXT,
        actor_name TEXT,
        login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(vault_id) REFERENCES vaults(id)
    )''')

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vault_id INTEGER,
        filename TEXT NOT NULL,
        encrypted_data BLOB NOT NULL,
        uploaded_by TEXT,
        upload_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(vault_id) REFERENCES vaults(id)
    )''')

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS invites (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER,
        invite_token TEXT UNIQUE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )''')

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS vault_threshold_shares (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vault_id INTEGER NOT NULL,
        share_index INTEGER NOT NULL,
        guardian_name TEXT NOT NULL,
        guardian_vault_id INTEGER,
        share_code TEXT NOT NULL,
        is_submitted INTEGER DEFAULT 0,
        submitted_at TIMESTAMP DEFAULT NULL,
        FOREIGN KEY(vault_id) REFERENCES vaults(id)
    )''')

    # --- Safe Auto-Migration ---
    cursor.execute("PRAGMA table_info(files)")
    file_cols = [row[1] for row in cursor.fetchall()]
    if 'uploaded_by' not in file_cols:
        cursor.execute("ALTER TABLE files ADD COLUMN uploaded_by TEXT")
        print("🔄 Migrated: files.uploaded_by")

    cursor.execute("PRAGMA table_info(audit_logs)")
    log_cols = [row[1] for row in cursor.fetchall()]
    if 'details' not in log_cols:
        cursor.execute("ALTER TABLE audit_logs ADD COLUMN details TEXT")
        print("🔄 Migrated: audit_logs.details")
    if 'actor_name' not in log_cols:
        cursor.execute("ALTER TABLE audit_logs ADD COLUMN actor_name TEXT")
        print("🔄 Migrated: audit_logs.actor_name")

    cursor.execute("PRAGMA table_info(secrets)")
    secret_cols = [row[1] for row in cursor.fetchall()]
    if 'created_by' not in secret_cols:
        cursor.execute("ALTER TABLE secrets ADD COLUMN created_by TEXT")
        print("🔄 Migrated: secrets.created_by")

    cursor.execute("PRAGMA table_info(vaults)")
    vault_cols = [row[1] for row in cursor.fetchall()]
    migrations = [
        ('shared_vault_id', 'INTEGER DEFAULT NULL'),
        ('failed_attempts', 'INTEGER DEFAULT 0'),
        ('lockout_until', 'TEXT'),
        ('totp_failed_attempts', 'INTEGER DEFAULT 0'),
        ('totp_lockout_until', 'TEXT'),
        ('threshold_enabled', 'INTEGER DEFAULT 0'),
        ('threshold_unlocked', 'INTEGER DEFAULT 0'),
        ('threshold_dek_verifier', 'TEXT DEFAULT NULL'),
        ('panic_password_hash', 'TEXT DEFAULT NULL'),
        ('panic_email', 'TEXT DEFAULT NULL'),
        ('is_decoy', 'INTEGER DEFAULT 0'),
        ('decoy_of', 'INTEGER DEFAULT NULL'),
        ('is_team_vault', 'INTEGER DEFAULT 0'),
        ('team_owner_id', 'INTEGER DEFAULT NULL'),
    ]
    for col, col_type in migrations:
        if col not in vault_cols:
            cursor.execute(f"ALTER TABLE vaults ADD COLUMN {col} {col_type}")
            print(f"🔄 Migrated: vaults.{col}")

    admin_pass = generate_password_hash(os.environ.get("ADMIN_PASSWORD", "admin123"))
    try:
        cursor.execute(
            "INSERT INTO vaults (vault_name, username, password_hash, is_master) "
            "VALUES ('Super Admin', 'admin', ?, 1)",
            (admin_pass,)
        )
        conn.commit()
        print("✅ Master Admin Account created")
    except sqlite3.IntegrityError:
        print("ℹ️ Master account already exists.")

    conn.commit()
    conn.close()
    print("✅ Database setup complete!")


if __name__ == '__main__':
    setup_db()