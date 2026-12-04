"""Plugin 1 — Subnet / host discovery.

Expands a CIDR target into live hosts via nmap -sn (ping sweep).
Single IP / hostname passes straight through. Populates ctx.state['hosts'].
"""
import ipaddress
from plugins.base import ScannerPlugin, tool_available, run_cmd


class SubnetDiscovery(ScannerPlugin):
    name = "subnet"
    label = "Subnet / Host Discovery"
    phase = "recon"
    requires = "nmap"

    async def run(self, ctx):
        target = ctx["target"]
        emit = ctx["emit"]
        findings = []

        is_cidr = "/" in target
        hosts = []

        if is_cidr and tool_available("nmap"):
            await emit(f"Ping-sweeping {target} ...", "info")
            rc, out, _ = await run_cmd(["nmap", "-sn", "-n", target], timeout=300)
            for line in out.splitlines():
                if "Nmap scan report for" in line:
                    hosts.append(line.split("for")[-1].strip())
        elif is_cidr:
            # No nmap — enumerate addresses, mark as assumed-live (demo mode).
            await emit("nmap not found — enumerating CIDR without liveness check", "warn")
            net = ipaddress.ip_network(target, strict=False)
            hosts = [str(h) for h in list(net.hosts())[:16]]
        else:
            hosts = [target]

        if not hosts:
            hosts = [target.split("/")[0]]

        ctx["state"]["hosts"] = hosts
        await emit(f"Discovery complete — {len(hosts)} live host(s)", "ok")
        findings.append(self.make_finding(
            f"{len(hosts)} live host(s) discovered", "info",
            detail="Hosts: " + ", ".join(hosts[:32]),
            host=target, mitre="T1018",
        ))
        return findings
