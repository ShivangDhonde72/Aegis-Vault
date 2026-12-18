import os
from cryptography.fernet import Fernet

KEY_FILE = "secret.key"


def load_key():
    if not os.path.exists(KEY_FILE):
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)
        try:
            os.chmod(KEY_FILE, 0o600)
        except Exception:
            pass
    with open(KEY_FILE, "rb") as f:
        return f.read()


cipher = Fernet(load_key())


def encrypt_data(data):
    return cipher.encrypt(data.encode()).decode()


def decrypt_data(encrypted_data):
    return cipher.decrypt(encrypted_data.encode()).decode()