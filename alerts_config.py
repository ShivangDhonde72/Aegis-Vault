"""
Aegis Vault — ALERT SERVICE CONFIGURATION
==========================================
⚠️ ADMIN ONLY — Users do NOT touch this file.
Configure SERVICE-LEVEL credentials ONCE. All users' alerts use these.
"""

# ============================================================
# 📧 EMAIL PROVIDER (Choose one)
# ============================================================
# Options: "gmail" | "sendgrid" | "smtp"
EMAIL_PROVIDER = "gmail"

# --- Option 1: Gmail (Testing / small scale) ---
# Setup: https://myaccount.google.com/apppasswords
# Requires 2-Step Verification ON
GMAIL_FROM_EMAIL = "shivangdhonde487@gmail.com"
GMAIL_APP_PASSWORD = "hwckqakwdtingnqe"          # 16-char, no spaces

# --- Option 2: SendGrid (Recommended for SaaS — 100/day FREE) ---
# Sign up: https://signup.sendgrid.com
# Create API Key: Settings → API Keys → Create
SENDGRID_API_KEY = ""
SENDGRID_FROM_EMAIL = "noreply@yourdomain.com"
SENDGRID_FROM_NAME = "Aegis Vault"

# --- Option 3: Custom SMTP (Mailgun, AWS SES, Postmark) ---
SMTP_HOST = "smtp.mailgun.org"
SMTP_PORT = 587
SMTP_USERNAME = ""
SMTP_PASSWORD = ""
SMTP_USE_TLS = True

# Email display (what user sees as sender)
EMAIL_FROM = "noreply@aegis-vault.com"
EMAIL_FROM_NAME = "Aegis Vault Security"
EMAIL_SUBJECT_PREFIX = "🚨 [Aegis Vault]"


# ============================================================
# 📱 SMS SERVICE (Twilio — optional)
# ============================================================
TWILIO_ENABLED = False
TWILIO_ACCOUNT_SID = ""
TWILIO_AUTH_TOKEN = ""
TWILIO_FROM_NUMBER = "+1234567890"


# ============================================================
# 🔔 PUSH NOTIFICATIONS (ntfy.sh — free, no account needed)
# ============================================================
NTFY_SERVER = "https://ntfy.sh"


# ============================================================
# GENERAL
# ============================================================
VAULT_NAME = "Aegis Vault"
VAULT_URL = "http://127.0.0.1:5000"
SUPPORT_EMAIL = "support@aegis-vault.com"