"""Scan engine — orchestrates plugins, scores risk, applies diff mode."""
import asyncio

from config import INTENSITY, SEVERITY_WEIGHTS
from core import db
from core.events import hub

from plugins.p1_subnet import SubnetDiscovery
from plugins.p2_portscan import PortScan
from plugins.p3_webvuln import WebVuln
from plugins.p4_injection import InjectionSurface
from plugins.p5_cve import CVEEnum
from plugins.p6_bruteforce import BruteforceExposure
from plugins.p7_direnum import DirEnum

# Registry — order matters (recon → discovery → web → exploit).
PLUGINS = {
    "subnet": SubnetDiscovery,
    "portscan": PortScan,
    "cve": CVEEnum,
    "webvuln": WebVuln,
    "injection": InjectionSurface,
    "direnum": DirEnum,
    "bruteforce": BruteforceExposure,
}

PLUGIN_ORDER = ["subnet", "portscan", "cve", "webvuln", "injection", "direnum", "bruteforce"]


def plugin_catalogue():
    out = []
    for key in PLUGIN_ORDER:
        cls = PLUGINS[key]
        out.append({"name": cls.name, "label": cls.label,
                    "phase": cls.phase, "requires": cls.requires})
    return out


def score(findings):
    """Composite 0–100 risk score from finding severities."""
    raw = sum(SEVERITY_WEIGHTS.get(f["severity"], 0) for f in findings)
    return min(100, raw)


async def run_scan(scan_id, target, intensity_name, selected_plugins, diff=True):
    intensity = INTENSITY.get(intensity_name, INTENSITY["normal"])
    state = {}
    all_findings = []

    async def emit(line, level="info"):
        await hub.log(scan_id, line, level)

    await hub.status(scan_id, "running", {"target": target})
    await emit(f"=== VulnHunter scan #{scan_id} → {target} ({intensity_name}) ===", "info")

    try:
        for key in PLUGIN_ORDER:
            if key not in selected_plugins:
                continue
            cls = PLUGINS[key]
            plugin = cls()
            await emit(f"--- {plugin.label} ---", "info")
            ctx = {
                "target": target,
                "intensity": intensity,
                "state": state,
                "emit": emit,
            }
            try:
                found = await plugin.run(ctx)
            except Exception as e:
                await emit(f"plugin '{key}' error: {e}", "error")
                found = []
            for f in found:
                all_findings.append(f)
                db.add_finding(scan_id, f)
                await hub.finding(scan_id, f)

        # ── Diff mode: compare against previous completed scan of this target ──
        if diff:
            prev = db.fingerprints_for_target(target, exclude_scan_id=scan_id)
            if prev:
                now = {f["fingerprint"] for f in all_findings}
                new = now - prev
                resolved = prev - now
                persistent = now & prev
                await emit(
                    f"Diff vs previous scan — {len(new)} new, "
                    f"{len(persistent)} persistent, {len(resolved)} resolved", "info")
                for f in all_findings:
                    f["diff"] = "new" if f["fingerprint"] in new else "persistent"

        risk = score(all_findings)
        results = {
            "target": target,
            "intensity": intensity_name,
            "risk_score": risk,
            "findings": all_findings,
            "summary": _summary(all_findings),
        }
        db.finish_scan(scan_id, risk, results)
        await emit(f"=== Scan complete — risk score {risk}/100, "
                   f"{len(all_findings)} finding(s) ===", "ok")
        await hub.status(scan_id, "complete", {"risk_score": risk,
                                               "findings": len(all_findings)})
        return results
    except Exception as e:
        db.fail_scan(scan_id, str(e))
        await emit(f"Scan failed: {e}", "error")
        await hub.status(scan_id, "failed")
        raise


def _summary(findings):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    return counts
