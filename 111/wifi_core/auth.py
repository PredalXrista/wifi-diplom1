from __future__ import annotations

import base64
import hashlib
import hmac
import os
from pathlib import Path


DEFAULT_AUTH_FILE = Path("data/auth_password.txt")


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_b64, digest_b64 = stored_hash.split("$", 1)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def get_stored_hash(auth_file: str | Path = DEFAULT_AUTH_FILE) -> str:
    env_hash = os.getenv("WIFI_MONITOR_PASSWORD_HASH", "").strip()
    if env_hash:
        return env_hash
    env_password = os.getenv("WIFI_MONITOR_PASSWORD", "").strip()
    if env_password:
        return hash_password(env_password, salt=b"env-password-demo")
    path = Path(auth_file)
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    return ""


def is_auth_enabled(auth_file: str | Path = DEFAULT_AUTH_FILE) -> bool:
    return bool(get_stored_hash(auth_file))


def set_local_password(password: str, auth_file: str | Path = DEFAULT_AUTH_FILE) -> Path:
    path = Path(auth_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(hash_password(password), encoding="utf-8")
    return path


def check_login(password: str, auth_file: str | Path = DEFAULT_AUTH_FILE) -> bool:
    stored = get_stored_hash(auth_file)
    if not stored:
        return True
    return verify_password(password, stored)
