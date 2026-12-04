"""Plugin 5 — CVE / exploit enumeration (searchsploit).

Takes the service/version banners from the port scan and queries searchsploit
for matching public exploits. Demo fallback maps a couple of well-known banners
to representative CVEs so the pipeline is demonstrable offline.
"""
import json
from plugins.base import ScannerPlugin, tool_available, run_cmd

# Minimal offline banner→CVE hints for demo mode only.
_DEMO_HINTS = {
    "OpenSSH 8.2": ("CVE-2020-15778", "high", "scp command injection (contextual)"),
    "Apache httpd 2.4.41": ("CVE-2021-41773", "critical", "Path traversal / RCE in 2.4.49/50 family — verify exact version"),
    "nginx 1.18.0": ("CVE-2021-23017", "high", "DNS resolver off-by-one"),
    "MySQL 5.7.33": ("CVE-2021-2154", "medium", "Server DML privilege escalation"),
}


class CVEEnum(ScannerPlugin):
    name = "cve"
    label = "CVE / Exploit Enumeration"
    phase = "discovery"
    requires = "searchsploit"

    async def run(self, ctx):
        emit = ctx["emit"]
        services = ctx["state"].get("services", {})
        findings = []

        banners = []
        for host, svcs in services.items():
            for s in svcs:
                if s.get("version"):
                    banners.append((host, s["port"], s["version"]))

        if not banners:
            await emit("No version banners to match against CVE data", "info")
            return findings

        for host, port, banner in banners:
            if tool_available("searchsploit"):
                await emit(f"searchsploit → {banner}", "info")
                try:
                    rc, out, _ = await run_cmd(
                        ["searchsploit", "--json", banner], timeout=60)
                    data = json.loads(out) if out.strip() else {}
                    hits = data.get("RESULTS_EXPLOIT", [])[:5]
                except Exception:
                    hits = []
                for h in hits:
                    title = h.get("Title", "exploit")
                    findings.append(self.make_finding(
                        f"Public exploit: {title[:90]}", "high",
                        detail=f"Path: {h.get('Path','')}  (banner: {banner})",
                        host=host, port=port, mitre="T1588.005",
                    ))
                    await emit(f"  exploit: {title[:80]}", "warn")
                if not hits:
                    await emit(f"  no searchsploit hits for {banner}", "ok")
            else:
                # demo hints
                for key, (cve, sev, note) in _DEMO_HINTS.items():
                    if key in banner:
                        findings.append(self.make_finding(
                            f"{cve} — {note}", sev,
                            detail=f"Matched banner: {banner}",
                            host=host, port=port, cve=cve, mitre="T1588.006",
                        ))
                        await emit(f"  {cve} candidate for {banner}", "warn")
        return findings
