"""Plugin 3 — Web vulnerability checks (nikto).

Runs nikto against every detected HTTP/HTTPS service. Parses nikto's output
lines into findings. Demo fallback emits a couple of representative issues.
"""
from plugins.base import ScannerPlugin, tool_available, run_cmd

_WEB_SERVICES = {"http", "https", "http-proxy", "http-alt"}

_DEMO = [
    ("Missing X-Frame-Options header", "medium", "OWASP A05:2021 — Security Misconfiguration"),
    ("Server banner discloses version", "low", "Information disclosure via Server header"),
    ("TRACE method enabled", "medium", "Cross-Site Tracing (XST) possible"),
]


class WebVuln(ScannerPlugin):
    name = "webvuln"
    label = "Web Vulnerability Scan"
    phase = "web"
    requires = "nikto"

    async def run(self, ctx):
        emit = ctx["emit"]
        services = ctx["state"].get("services", {})
        findings = []

        web_targets = []
        for host, svcs in services.items():
            for s in svcs:
                if s["service"] in _WEB_SERVICES or s["port"] in (80, 443, 8080, 8443):
                    scheme = "https" if ("https" in s["service"] or s["port"] in (443, 8443)) else "http"
                    web_targets.append((host, s["port"], scheme))

        if not web_targets:
            await emit("No web services detected — skipping web vuln scan", "info")
            return findings

        for host, port, scheme in web_targets:
            url = f"{scheme}://{host}:{port}"
            if tool_available("nikto"):
                await emit(f"nikto → {url}", "info")
                try:
                    rc, out, _ = await run_cmd(
                        ["nikto", "-h", url, "-maxtime", "120s", "-nointeractive"], timeout=200)
                except Exception as e:
                    await emit(f"nikto error on {url}: {e}", "error")
                    continue
                for line in out.splitlines():
                    line = line.strip()
                    if line.startswith("+ ") and len(line) > 10:
                        findings.append(self.make_finding(
                            line[2:][:120], "medium", detail=line[2:],
                            host=host, port=port, owasp="A05:2021", mitre="T1595",
                        ))
                        await emit(f"  {line[2:][:90]}", "warn")
            else:
                await emit(f"nikto not found — demo web findings for {url}", "warn")
                for title, sev, detail in _DEMO:
                    findings.append(self.make_finding(
                        title, sev, detail=detail, host=host, port=port,
                        owasp="A05:2021", mitre="T1595",
                    ))
        return findings
