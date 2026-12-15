import hashlib
import hmac
import secrets
import time

from . import config, database

_ITERATIONS = 200_000


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), _ITERATIONS)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    candidate = hash_password(password, salt).split("$", 1)[1]
    return hmac.compare_digest(candidate, digest)


def create_user(username: str, password: str) -> int | None:
    if not username or len(username) < 3:
        return None
    if not password or len(password) < 8:
        return None
    try:
        return database.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
            (username, hash_password(password), database.now()),
        )
    except Exception:
        return None


def authenticate(username: str, password: str) -> str | None:
    row = database.query("SELECT * FROM users WHERE username = ?", (username,), one=True)
    if not row or not verify_password(password, row["password_hash"]):
        return None
    token = secrets.token_urlsafe(32)
    now = database.now()
    database.execute(
        "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (token, row["id"], now, now + config.SESSION_TTL_HOURS * 3600),
    )
    return token


def get_user_by_session(token: str | None):
    if not token:
        return None
    row = database.query(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token = ? AND s.expires_at > ?",
        (token, time.time()),
        one=True,
    )
    return row


def destroy_session(token: str):
    database.execute("DELETE FROM sessions WHERE token = ?", (token,))
