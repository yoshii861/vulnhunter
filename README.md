# 🛡️ VulnHunter

> **Automated penetration-testing framework with a real-time SOC dashboard.**
> Orchestrates seven modular scanner plugins against a target, streams findings
> live over WebSockets, scores composite risk, and exports branded HTML/PDF
> reports mapped to OWASP and MITRE ATT&CK.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![WebSockets](https://img.shields.io/badge/WebSockets-live%20feed-00e5ff)
![License](https://img.shields.io/badge/License-MIT-green)

> ⚠️ **Authorised testing only** — see the [Authorised use only](#authorised-use-only) section below.

---

## Features

| Area | Detail |
|---|---|
| **7 scanner plugins** | Subnet discovery · Port/service scan · CVE enum · Web vuln · SQLi/XSS surface · Directory enum · Brute-force exposure |
| **Live SOC dashboard** | WebSocket log stream, findings table, risk ring, scan history |
| **Risk scoring** | Composite 0–100 from severity-weighted findings |
| **Diff mode** | Compares a scan to the previous scan of the same target — flags findings `new` / `persistent` / `resolved` |
| **Scan templates** | Save plugin + intensity presets |
| **Credentials vault** | Fernet-encrypted at rest, for authorised authenticated testing |
| **Authentication** | JWT bearer tokens, bcrypt-hashed passwords, admin / analyst roles |
| **Reports** | Self-contained dark-theme HTML; PDF via `wkhtmltopdf` |
| **REST API** | 22 endpoints — see the list at the top of `backend/app.py` |

**Intensity profiles:** `stealth` (-T2, top 100) · `normal` (-T3, top 1000) · `aggressive` (-T4, all ports)

VulnHunter runs offline in **demo mode** when the external tools below aren't
installed, so you can explore the dashboard and report pipeline without a lab.

---

## Quick start (Kali / Linux / WSL2)

```bash
# optional — real tooling (demo fallback works without these)
sudo apt update && sudo apt install -y nmap nikto exploitdb gobuster wkhtmltopdf

./start.sh
```

Then open **http://localhost:8000** — first-run login `admin` / `changeme`.
**Change `VH_ADMIN_PASS` before exposing this beyond localhost.**

### Manual run
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements.txt
cd backend && python -m uvicorn app:app --host 0.0.0.0 --port 8000
```

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
cd backend
python -m uvicorn app:app --host 0.0.0.0 --port 8000
```

---

## Configuration

All settings live in `backend/config.py` and can be overridden by environment
variables of the same name:

| Var | Default | Purpose |
|---|---|---|
| `VH_PORT` | `8000` | Listen port |
| `VH_ADMIN_USER` / `VH_ADMIN_PASS` | `admin` / `changeme` | First-run admin account |
| `VH_JWT_SECRET` | auto-generated → `data/.secret` | Token signing key |
| `VH_VAULT_KEY` | derived from JWT secret | Fernet key for the vault |
| `VH_JWT_EXPIRE_MINUTES` | `480` | Token lifetime |

No secrets are committed: the JWT signing key is generated at runtime into
`data/.secret` (git-ignored) unless supplied via `VH_JWT_SECRET`. Passwords are
bcrypt-hashed, and vault entries are Fernet-encrypted at rest.

---

## Tech stack

**Backend:** Python · FastAPI · Uvicorn · WebSockets · SQLite · PyJWT · bcrypt · cryptography (Fernet)
**Frontend:** single-file HTML / JS SOC dashboard
**Optional external tools:** nmap · nikto · searchsploit · gobuster · wkhtmltopdf

## Project layout

```
vulnhunter/
├── start.sh                 launcher (venv + deps + run)
├── backend/
│   ├── app.py               FastAPI app, 22 endpoints, WebSocket feed
│   ├── config.py            all tunables
│   ├── core/                db · auth (JWT+bcrypt) · vault (Fernet) · events · engine · reporting
│   └── plugins/             p1_subnet … p7_direnum (7-phase pipeline)
├── frontend/index.html      single-file SOC dashboard
├── data/                    SQLite DB + secrets  (git-ignored)
└── reports/                 generated HTML / PDF  (git-ignored)
```

---

## Authorised use only

VulnHunter is an **offensive security tool**. Only run it against systems you
**own** or have **explicit written permission** to test. Unauthorised scanning,
access to, or interference with computer systems is a criminal offence under the
**Computer Misuse Act 1990** (UK) and equivalent legislation elsewhere.

By design, the brute-force and injection plugins are **non-weaponising** — they
report exposed surface rather than launching credential attacks or submitting
live payloads. Use your own authorised tooling for active exploitation against
lab targets you control.

---

## How it was built

Designed by Dean Roach. Built with AI-assisted development (Claude Code);
architecture, testing and validation by me.

## License

Released under the [MIT License](LICENSE).

## Author

**Dean Roach** ("Yoshii")
- 💼 LinkedIn: [dean-roach-074a5149](https://linkedin.com/in/dean-roach-074a5149)
- 🐙 GitHub: [@yoshii861](https://github.com/yoshii861)
- 🧠 TryHackMe: [deanjroach84](https://tryhackme.com/p/deanjroach84)
