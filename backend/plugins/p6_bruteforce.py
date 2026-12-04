"""Plugin 6 — Brute-force exposure check (reporting only).

By default this plugin is DEFENSIVE: it does not attempt credential guessing.
It flags services that are commonly brute-forced (SSH, FTP, RDP, MySQL, SMB,
Telnet) as exposed attack surface, and notes whether a credential set exists in
the vault for authorised testing. Actual guessing is left to the operator with
their own tooling on their own authorised targets — VulnHunter will not launch
an unattended credential attack against arbitrary hosts.
"""
from plugins.base import ScannerPlugin
from core import vault

_BRUTE_SERVICES = {
    "ssh": ("high", "T1110"),
    "ftp": ("high", "T1110"),
    "telnet": ("critical", "T1110"),
    "rdp": ("high", "T1110"),
    "mysql": ("medium", "T1110"),
    "ms-sql-s": ("high", "T1110"),
    "smb": ("high", "T1110"),
    "microsoft-ds": ("high", "T1110"),
    "vnc": ("high", "T1110"),
    "postgresql": ("medium", "T1110"),
}


class BruteforceExposure(ScannerPlugin):
    name = "bruteforce"
    label = "Brute-force Exposure"
    phase = "exploit"
    requires = None

    async def run(self, ctx):
        emit = ctx["emit"]
        services = ctx["state"].get("services", {})
        findings = []
        have_creds = {l["label"] for l in vault.labels()}

        for host, svcs in services.items():
            for s in svcs:
                sev_mitre = _BRUTE_SERVICES.get(s["service"])
                if not sev_mitre:
                    continue
                sev, mitre = sev_mitre
                note = "Credential set available in vault for authorised testing." \
                    if host in have_creds else "No stored credentials; manual authorised testing required."
                findings.append(self.make_finding(
                    f"{s['service'].upper()} exposed — brute-force target",
                    sev,
                    detail=f"{s['service']} on {host}:{s['port']}. {note}",
                    host=host, port=s["port"], mitre=mitre,
                ))
                await emit(f"  brute-force surface: {host}:{s['port']} {s['service']}", "warn")

        if not findings:
            await emit("No commonly brute-forced services exposed", "ok")
        return findings
