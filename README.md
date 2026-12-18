# 🔐 Aegis Vault

> **A high-tech, self-hosted encrypted password manager with Panic Mode (Duress), (5,7) Shamir Threshold Recovery, Team Vaults, and 2FA.**

![Python](https://img.shields.io/badge/Python-3.9+-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0+-000000?style=flat-square&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-3-003B57?style=flat-square&logo=sqlite&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

---

## ✨ Features

### 🔒 Core Security & Structured Storage
- **Fernet Encryption (AES-128-CBC + HMAC-SHA256)** for all secrets & files.
- **JSON Structured Records** — 11 categorized secret types with dynamic forms.
- **2FA / TOTP** login with QR code setup and 30-second synced countdown timer.
- **Brute-force Protection** — automatic 15-minute lockout after 5 failed attempts (both password & 2FA).
- **Password Audit** — detects weak (<8 chars) and reused passwords.
- **Burn After Read** — single-use, atomic self-destructing secret links.

### 🎭 Panic Mode (Duress / Decoy Vault)
- Configure a separate **Panic Password** different from your real password.
- Entering the Panic Password silently opens a believable **Decoy Vault** with fake data.
- Background worker captures a **Webcam Photo**, **IP Geolocation**, and **Device/Browser Metadata** and emails it to your **Panic Alert Email**.
- Continues sending periodic location beacons (including GPS if browser permits) while the decoy session is active.

### 🔐 (5,7) Shamir Threshold Recovery
- Team Vaults can be protected by **Shamir's Secret Sharing over GF(2^521-1)**.
- Team DEK (Data Encryption Key) is split into **7 Guardian Shares**.
- Any **5 shares** are required to reconstruct the DEK and unlock the vault.
- Auto-relocks after 15 minutes; owner has backup guardian shares for recovery.

### 👥 Team Vaults
- Invite team members via secure shareable links or invite codes.
- Seamless switching between **🏠 Personal Vault** and **👥 Team Vault**.
- Remove members or leave a team anytime.

### 📁 11 Secret Categories
| Category | Fields Stored (JSON) |
|---|---|
| 🔑 **Password** | Title, Username/Email, Password, URL |
| 📝 **Secure Note** | Title, Note Content |
| 💳 **Card** | Holder Name, Card Number (auto-format), Expiry (MM/YY), CVV (sequential flow) |
| ⏱️ **TOTP (2FA)** | Account, Secret Key, Algorithm, Digits, Period (30s synced UI) |
| 🪙 **Crypto Seed** | Wallet Name, 12/24-word Seed Phrase, Passphrase |
| 🗝️ **Private Key** | Label, Private Key, Network |
| 🔗 **Exchange API** | Service, API Key, API Secret, Endpoint |
| 🖥️ **SSH Key** | Host/IP, Port, Username, Private Key, Passphrase |
| 📄 **.env File** | Project Name, Raw `.env` content + parsed `KEY=VALUE` map |
| 🗄️ **Database Creds** | DB Type, Host, Port, Database, Username, Password |
| ☁️ **Cloud Secrets** | Provider, Account ID, Access Key, Secret Key, Region |

### 👑 Admin Dashboard
- Master admin panel to view all users, all secrets, and encrypted files.
- User management (View details, Reset 2FA, Delete user).
- Global security & activity audit logs with action badges.

---

## 🛠️ Tech Stack

- **Backend:** Python 3, Flask
- **Database:** SQLite (WAL mode, Foreign Keys enabled)
- **Cryptography:** `cryptography` (Fernet), Custom Shamir Secret Sharing
- **2FA:** `pyotp`, `qrcode`, `Pillow`
- **Webcam Capture:** `opencv-python`
- **Email Alerts:** `smtplib` (Gmail SMTP with App Password)
- **Config:** `python-dotenv`

---

## 🚀 Setup & Installation

### Prerequisites
- Python 3.9 or higher
- Webcam (optional, for Panic Mode photo capture)
- Gmail account with 2-Step Verification enabled (for App Password)

### 1. Clone the Repository
```bash
git clone https://github.com/ShivangDhonde72/Aegis-Vault.git
cd Aegis-Vault
