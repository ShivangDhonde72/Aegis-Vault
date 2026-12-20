# 🛡️ Aegis Vault — Multi-Tenant Encrypted Secret & File Vault

A high-tech, multi-user encrypted vault built with **Python & Flask** that secures passwords, developer secrets, crypto keys, and files using **Fernet (AES + HMAC)** encryption, **TOTP 2FA**, **(5,7) Shamir Secret Sharing**, **Team Sharing**, and a **Duress/Panic Decoy Mode**.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Web%20Framework-000000?style=for-the-badge&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Cryptography](https://img.shields.io/badge/Cryptography-Fernet%20Encryption-EE4C2C?style=for-the-badge)
![Security](https://img.shields.io/badge/Focus-Cyber%20Security-00FF41?style=for-the-badge)

---

## ✨ Key Features

### 🔐 Core Security & Encryption
- **Password Hashing:** Secure password storage using Werkzeug hashing (`generate_password_hash` / `check_password_hash`).
- **Symmetric Encryption:** All secrets and files are encrypted at rest using **Fernet** (AES-128-CBC + HMAC-SHA256).
- **Brute-Force Protection:** Automatic account lockout after **5 failed attempts** (15 minutes lockout).
- **Two-Factor Authentication (TOTP):** QR-based 2FA setup using `pyotp`, with separate 2FA attempt lockout.
- **Role-Based Access Control:** Super Admin, Vault Owner, Team Member (Guest), and Personal Mode.

### 🗂️ 11 Secret Categories
Store and manage:
- 🔑 Passwords / Logins
- 📝 Secure Notes
- 💳 Cards (Number, Expiry, CVV)
- ⏱️ 2FA / TOTP Secret Keys (with **Live 6-digit Code Generator** + 30s countdown)
- 🪙 Crypto Seed Phrases (12/24 words)
- 🗝️ Private Keys
- 🔗 Exchange API Keys & Secrets
- 🖥️ SSH / RSA Keys
- 📄 `.env` Files
- 🗄️ Database Credentials
- ☁️ Stripe / AWS Cloud Keys

### 🚀 High-Tech Features
- **🔥 Burn-After-Read Links:** Generate one-time self-destructing URLs for securely sharing secrets.
- **🛡️ Password Health Audit:** Detects weak (`< 8` chars) and reused passwords.
- **📁 Encrypted File Vault:** Upload/download encrypted files (5 MB limit) with uploader tracking.
- **👥 Team Sharing:** Invite via link/code, join/leave team, switch between Personal & Team Vault, remove members, and track team contributions (`👥 TEAM` badges).
- **🚨 Duress / Panic Mode (Decoy Vault):**
  - Entering a separate **Panic Password** silently opens a believable **Fake/Decoy Vault** with dummy records (Netflix, Amazon, WiFi).
  - Runs a background worker to capture a **webcam photo** (OpenCV), resolve **IP Geolocation** (`ip-api.com`), collect **client GPS/device beacon** (JS), and send an **SMTP alert email**.
- **🕵️ Hidden Secret Vault:** Opens `/secret_vault` via the hidden search keyword (`secret_vault` / `unlock` / `secret`) or keyboard shortcut (`Ctrl + Shift + Alt + S` / `Alt + Shift + V`).
- **📊 Audit Trail:** Color-coded activity log recording `LOGIN`, `ADD SECRET`, `UPLOAD FILE`, `PANIC LOGIN`, `PANIC BEACON`, `ENABLE THRESHOLD`, etc., with IP, User-Agent, and timestamp.

---

## 🏗️ Project Structure

```text
secret/
├── app.py                  # Main Flask application, routes & security logic
├── init_db.py              # Database schema setup & safe auto-migrations
├── vault_core.py           # Fernet encryption/decryption helpers
├── alerts.py               # SMTP email alerting (with webcam attachment)
├── requirements.txt        # Python dependencies
├── sensitive_vault.db      # SQLite database (auto-generated, do not commit)
├── secret.key              # Fernet key (auto-generated, do not commit)
├── captures/               # Panic mode webcam captures (auto-generated)
├── static/
│   ├── vault.css           # Dark cyberpunk UI styling
│   └── vault.js            # Hidden search, shortcuts & clipboard auto-clear
└── templates/
    ├── base.html
    ├── login.html
    ├── register.html
    ├── dashboard.html
    ├── setup_2fa.html
    ├── verify_2fa.html
    ├── audit.html
    ├── user_detail.html
    └── secret_vault.html
