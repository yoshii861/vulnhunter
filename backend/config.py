"""
VulnHunter — central configuration.

All tunables live here so the project is portable across machines.
Override any value with an environment variable of the same name.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
DATA_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)


def _env(key, default):
    return os.environ.get(key, default)


# ── Server ────────────────────────────────────────────────────────────────
HOST = _env("VH_HOST", "0.0.0.0")
PORT = int(_env("VH_PORT", "8000"))

# ── Database ──────────────────────────────────────────────────────────────
DB_PATH = DATA_DIR / "vulnhunter.db"

# ── Auth (JWT) ────────────────────────────────────────────────────────────
# On first run a random secret is generated and persisted to data/.secret
# unless VH_JWT_SECRET is set in the environment.
_SECRET_FILE = DATA_DIR / ".secret"


def _jwt_secret():
    env = os.environ.get("VH_JWT_SECRET")
    if env:
        return env
    if _SECRET_FILE.exists():
        return _SECRET_FILE.read_text().strip()
    import secrets
    s = secrets.token_urlsafe(48)
    _SECRET_FILE.write_text(s)
    return s


JWT_SECRET = _jwt_secret()
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(_env("VH_JWT_EXPIRE_MINUTES", "480"))

# Default admin credentials (change immediately in production).
DEFAULT_ADMIN_USER = _env("VH_ADMIN_USER", "admin")
DEFAULT_ADMIN_PASS = _env("VH_ADMIN_PASS", "changeme")

# ── Credentials vault (Fernet) ────────────────────────────────────────────
# A Fernet key is derived from the JWT secret if VH_VAULT_KEY is unset.
VAULT_KEY = os.environ.get("VH_VAULT_KEY")  # base64 32-byte Fernet key, optional

# ── Scan intensity profiles ───────────────────────────────────────────────
INTENSITY = {
    "stealth":    {"timing": "-T2", "top_ports": 100,  "threads": 20},
    "normal":     {"timing": "-T3", "top_ports": 1000, "threads": 50},
    "aggressive": {"timing": "-T4", "top_ports": 0,    "threads": 100},  # 0 = all ports
}

# ── Risk scoring weights (composite 0–100) ────────────────────────────────
SEVERITY_WEIGHTS = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}

# ── External tool names (looked up on PATH; graceful demo fallback) ────────
TOOLS = {
    "nmap": "nmap",
    "nikto": "nikto",
    "searchsploit": "searchsploit",
    "gobuster": "gobuster",
}
