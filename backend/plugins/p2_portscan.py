"""Plugin 2 — Port & service scan (nmap -sV).

Scans discovered hosts, records open ports + service/version banners into
ctx.state['services'] = {host: [{port, proto, service, version}, ...]}.
Falls back to a small demo service map when nmap is unavailable.
"""
import re
from plugins.base import ScannerPlugin, tool_available, run_cmd

_DEMO = [
    {"port": 22, "proto": "tcp", "service": "ssh", "version": "OpenSSH 8.2p1"},
    {"port": 80, "proto": "tcp", "service": "http", "version": "Apache httpd 2.4.41"},
    {"port": 443, "proto": "tcp", "service": "https", "version": "nginx 1.18.0"},
    {"port": 3306, "proto": "tcp", "service": "mysql", "version": "MySQL 5.7.33"},
]

_LINE = re.compile(r"^(\d+)/(\w+)\s+open\s+(\S+)\s*(.*)$")


class PortScan(ScannerPlugin):
    name = "portscan"
    label = "Port & Service Scan"
    phase = "discovery"
    requires = "nmap"

    async def run(self, ctx):
        emit = ctx["emit"]
        intensity = ctx["intensity"]
        hosts = ctx["state"].get("hosts", [ctx["target"]])
        services = {}
        findings = []

        for host in hosts:
            if tool_available("nmap"):
                port_arg = (["-p-"] if intensity.get("top_ports") == 0
                            else ["--top-ports", str(intensity.get("top_ports", 1000))])
                cmd = ["nmap", "-sV", "-n", intensity.get("timing", "-T3"), *port_arg, host]
                await emit(f"Scanning {host} ({' '.join(port_arg)}) ...", "info")
                try:
                    rc, out, _ = await run_cmd(cmd, timeout=900)
                except Exception as e:
                    await emit(f"nmap error on {host}: {e}", "error")
                    continue
                found = []
                for line in out.splitlines():
                    m = _LINE.match(line.strip())
                    if m:
                        port, proto, svc, ver = m.groups()
                        found.append({"port": int(port), "proto": proto,
                                      "service": svc, "version": ver.strip()})
                services[host] = found
            else:
                await emit(f"nmap not found — demo service map for {host}", "warn")
                services[host] = list(_DEMO)

            for s in services[host]:
                await emit(f"  {host}:{s['port']}/{s['proto']} {s['service']} {s['version']}", "ok")
                findings.append(self.make_finding(
                    f"Open port {s['port']}/{s['proto']} — {s['service']}",
                    "info",
                    detail=f"Service: {s['service']} {s['version']}",
                    host=host, port=s["port"], mitre="T1046",
                ))

        ctx["state"]["services"] = services
        return findings
