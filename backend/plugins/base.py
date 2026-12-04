"""Base class and shared helpers for scanner plugins."""
import shutil
import asyncio
import hashlib


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def fingerprint(*parts) -> str:
    """Stable fingerprint for a finding, used by diff mode."""
    raw = "|".join(str(p) for p in parts if p is not None)
    return hashlib.sha1(raw.encode()).hexdigest()[:16]


async def run_cmd(cmd, timeout=600):
    """Run a command, return (returncode, stdout, stderr). Never raises on
    non-zero exit; raises asyncio.TimeoutError on timeout."""
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise
    return proc.returncode, out.decode(errors="replace"), err.decode(errors="replace")


class ScannerPlugin:
    """Subclass contract:

      name        : short id used in templates / UI
      label       : human label
      phase       : recon | discovery | web | exploit (ordering hint)
      requires    : external tool name, or None for pure-python plugins

    async run(ctx) -> list[finding dict]
      ctx has: target, intensity (dict), emit(line, level), add(finding),
               state (shared dict across plugins in this scan)
    """

    name = "base"
    label = "Base Plugin"
    phase = "recon"
    requires = None

    async def run(self, ctx):
        raise NotImplementedError

    # convenience ------------------------------------------------------------
    def make_finding(self, title, severity, detail="", host=None, port=None,
                     cve=None, owasp=None, mitre=None):
        return {
            "plugin": self.name,
            "title": title,
            "severity": severity,
            "detail": detail,
            "host": host,
            "port": port,
            "cve": cve,
            "owasp": owasp,
            "mitre": mitre,
            "fingerprint": fingerprint(self.name, title, host, port, cve),
        }
