"""Plugin 4 — SQLi / XSS surface check (passive, safe).

This plugin does NOT weaponise anything. Against detected web services it:
  * fetches the root page,
  * flags forms and query-parameter entry points as injection *surface*,
  * checks for reflected-input echo (a classic XSS smell) using a benign,
    non-executing marker string.

It never submits payloads to third-party targets and is intended for your own
authorised lab hosts. Pure-python (urllib), no external tool required.
"""
import re
import urllib.request
import urllib.parse
from plugins.base import ScannerPlugin

_WEB_SERVICES = {"http", "https", "http-proxy", "http-alt"}
_MARKER = "vhprobe12345"  # inert reflection marker — not an executable payload
_FORM = re.compile(r"<form\b", re.I)
_INPUT = re.compile(r"<input\b", re.I)


class InjectionSurface(ScannerPlugin):
    name = "injection"
    label = "SQLi / XSS Surface"
    phase = "web"
    requires = None

    def _fetch(self, url, timeout=8):
        req = urllib.request.Request(url, headers={"User-Agent": "VulnHunter/2.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(200000).decode(errors="replace")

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

        if not targets:
            return findings

        for host, port, scheme in targets:
            base = f"{scheme}://{host}:{port}/"
            await emit(f"Probing injection surface at {base}", "info")
            try:
                body = self._fetch(base)
            except Exception as e:
                await emit(f"  could not fetch {base}: {e}", "warn")
                continue

            forms = len(_FORM.findall(body))
            inputs = len(_INPUT.findall(body))
            if forms:
                findings.append(self.make_finding(
                    f"{forms} form(s), {inputs} input(s) — injection surface",
                    "low",
                    detail="Forms accept user input; test for SQLi/XSS on authorised targets.",
                    host=host, port=port, owasp="A03:2021", mitre="T1190",
                ))
                await emit(f"  {forms} form(s) / {inputs} input(s) detected", "ok")

            # Benign reflected-input check via a harmless query parameter.
            try:
                probe = base + "?q=" + _MARKER
                reflected = _MARKER in self._fetch(probe)
            except Exception:
                reflected = False
            if reflected:
                findings.append(self.make_finding(
                    "Reflected input observed (possible XSS)", "high",
                    detail="A benign marker in ?q= was echoed unescaped. Investigate output encoding.",
                    host=host, port=port, owasp="A03:2021", mitre="T1059.007",
                ))
                await emit("  reflected input detected — possible XSS", "warn")
        return findings
