"""Fernet-encrypted credentials vault.

Stores engagement credentials (e.g. for authenticated brute-force targets)
encrypted at rest. The Fernet key comes from VH_VAULT_KEY, or is derived
deterministically from the JWT secret so the vault survives restarts without
extra configuration.
"""
import json
import time
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from config import VAULT_KEY, JWT_SECRET
from core import db


def _key() -> bytes:
    if VAULT_KEY:
        return VAULT_KEY.encode()
    # Derive a stable 32-byte urlsafe-base64 key from the JWT secret.
    digest = hashlib.sha256(JWT_SECRET.encode()).digest()
    return base64.urlsafe_b64encode(digest)


_fernet = Fernet(_key())


def store(label: str, data: dict):
    blob = _fernet.encrypt(json.dumps(data).encode()).decode()
    with db.connect() as c:
        c.execute(
            "INSERT OR REPLACE INTO vault (label, blob, created) VALUES (?,?,?)",
            (label, blob, time.time()),
        )


def retrieve(label: str):
    with db.connect() as c:
        row = c.execute("SELECT blob FROM vault WHERE label=?", (label,)).fetchone()
    if not row:
        return None
    try:
        return json.loads(_fernet.decrypt(row["blob"].encode()).decode())
    except InvalidToken:
        return None


def labels():
    with db.connect() as c:
        rows = c.execute("SELECT label, created FROM vault ORDER BY label").fetchall()
        return [dict(r) for r in rows]
