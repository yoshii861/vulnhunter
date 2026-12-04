"""JWT authentication + bcrypt password hashing."""
import time
import hashlib
import hmac

import jwt  # PyJWT
import bcrypt

from config import JWT_SECRET, JWT_ALGORITHM, JWT_EXPIRE_MINUTES, DEFAULT_ADMIN_USER, DEFAULT_ADMIN_PASS
from core import db


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()


def verify_password(plain: str, pw_hash: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode(), pw_hash.encode())
    except ValueError:
        return False


def ensure_admin():
    """Create the default admin account on first run."""
    with db.connect() as c:
        row = c.execute("SELECT id FROM users WHERE username=?", (DEFAULT_ADMIN_USER,)).fetchone()
        if not row:
            c.execute(
                "INSERT INTO users (username, pw_hash, role, created) VALUES (?,?,?,?)",
                (DEFAULT_ADMIN_USER, hash_password(DEFAULT_ADMIN_PASS), "admin", time.time()),
            )


def authenticate(username: str, password: str):
    with db.connect() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row or not verify_password(password, row["pw_hash"]):
        return None
    return {"username": row["username"], "role": row["role"]}


def issue_token(user: dict) -> str:
    payload = {
        "sub": user["username"],
        "role": user["role"],
        "iat": int(time.time()),
        "exp": int(time.time()) + JWT_EXPIRE_MINUTES * 60,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str):
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None
