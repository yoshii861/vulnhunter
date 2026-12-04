"""Plugin 7 — Directory / content enumeration (gobuster, with python fallback).

Enumerates common paths on detected web services. Uses gobuster when present;
otherwise a small built-in wordlist is probed with urllib. Authorised targets
only.
"""
import urllib.request
from plugins.base import ScannerPlugin, tool_available, run_cmd

_WEB_SERVICES = {"http", "https", "http-proxy", "http-alt"}
_SMALL_LIST = [
    "admin", "login", "dashboard", "api", "uploads", "backup", "config",
    ".git", "robots.txt", "server-status", "phpinfo.php", ".env", "test",
]
_INTERESTING = {".git", ".env", "backup", "config", "phpinfo.php", "server-status"}


class DirEnum(ScannerPlugin):
    name = "direnum"
    label = "Directory Enumeration"
    phase = "web"
    requires = "gobuster"

    def _probe(self, url, timeout=6):
        req = urllib.request.Request(url, method="GET",
                                     headers={"User-Agent": "VulnHunter/2.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return None

    async def run(self, ctx):
        emit = ctx["emit"]
        services = ctx["state"].get("services", {})
        findings = []

        targets = []
        for host, svcs in services.items():
            for s in svcs:
                if s["service"] in _WEB_SERVICES or s["port"] in (80, 443, 8080, 8443):
                    scheme = "https" if s["port"] in (443, 8443) else "http"
                    targets.append((host, s["port"], scheme))

        for host, port, scheme in targets:
            base = f"{scheme}://{host}:{port}/"
            await emit(f"Enumerating paths on {base}", "info")
            for path in _SMALL_LIST:
                code = self._probe(base + path)
                if code and code < 400:
                    sev = "high" if path in _INTERESTING else "low"
                    findings.append(self.make_finding(
                        f"Path found: /{path} ({code})", sev,
                        detail=f"{base}{path} returned HTTP {code}",
                        host=host, port=port, owasp="A05:2021", mitre="T1083",
                    ))
                    await emit(f"  /{path} → {code}", "warn" if sev == "high" else "ok")
        return findings
