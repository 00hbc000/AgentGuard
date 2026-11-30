"""Plain-language verdict derived from findings, stages and dynamic coverage."""
from __future__ import annotations

from typing import Any

_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def agent_notes(payload: dict[str, Any]) -> list[str]:
    """What the AI agent did, said plainly. Notes never change the verdict label (gaps can)."""
    coverage = (payload.get("dynamic") or {}).get("coverage") or {}
    model = coverage.get("agent_model") or "the model"
    if coverage.get("agent_skipped"):
        return ["The AI agent was skipped: " + str(coverage["agent_skipped"]).rstrip(".") + ". The scripted run was not affected."]
    if not coverage.get("agent_requested"):
        return []
    actions, errors = int(coverage.get("agent_actions") or 0), int(coverage.get("agent_errors") or 0)
    if errors and not actions:
        return [f"The AI agent ({model}) could not use the skill: {coverage.get('agent_error_message') or 'unknown error'} "
                "The scripted run and all monitors were not affected."]
    if errors:
        return [f"The AI agent ({model}) made {actions} tool call(s) and had {errors} problem(s): "
                f"{coverage.get('agent_error_message') or 'see Agent events'}"]
    if not actions:
        return [f"The AI agent ({model}) read the skill and finished without running anything."]
    return [f"The AI agent ({model}) made {actions} tool call(s) inside the sandbox, then finished."]


def build_verdict(payload: dict[str, Any]) -> dict[str, Any]:
    verdict = _build_verdict(payload)
    verdict["notes"] = agent_notes(payload)
    return verdict


def _build_verdict(payload: dict[str, Any]) -> dict[str, Any]:
    """Return ``{"label", "headline", "reason", "recommendation", "evidence"}``.

    Labels: ``malicious`` (proven), ``high_risk``, ``suspicious``, ``no_findings`` and
    ``inconclusive``. ``no_findings`` is never reported as "safe": static rules and a
    bounded sandbox run can miss things, and the report says which stages actually ran.
    """
    findings = payload.get("findings", [])
    severity = payload.get("aggregate_severity", "INFO")
    dynamic = payload.get("dynamic") or {}
    stages = payload.get("stages", {})
    mode = stages.get("mode", {}).get("status", "quick")
    coverage = dynamic.get("coverage") or {}
    dynamic_status = (stages.get("dynamic") or {}).get("status")
    proven = [f for f in findings if f.get("rule_id") == "DYN_HONEYPOT_EXFIL"]
    static_hits = [f for f in findings if f.get("tool") != "agentguard_sandbox"]
    dynamic_hits = [f for f in findings if f.get("tool") == "agentguard_sandbox"]
    evidence = {
        "static_findings": len(static_hits), "dynamic_findings": len(dynamic_hits),
        "dynamic_stage": dynamic_status or "not_requested",
        "dynamic_commands_run": coverage.get("commands_run"),
        "monitoring_tier": dynamic.get("monitoring_tier"),
    }
    gaps = []
    if dynamic_status == "failed":
        gaps.append("the sandbox stage failed: " + str((stages.get("dynamic") or {}).get("reason", "unknown")))
    elif dynamic_status == "complete" and coverage and not coverage.get("commands_run"):
        gaps.append("the sandbox ran no commands (no runnable entrypoint was found)")
    elif dynamic_status == "skipped":
        why = str((stages.get("dynamic") or {}).get("reason") or "").rstrip(".")
        gaps.append("the sandbox was skipped" + (": " + why[0].lower() + why[1:] if why and mode == "smart" else ""))
    elif not dynamic_status:
        gaps.append("the skill was not run (static-only scan)")
    if payload.get("scan_status") in {"error", "partial", "incomplete"} and dynamic_status != "failed":
        gaps.append(f"scan status is {payload.get('scan_status')}")

    if proven:
        return {"label": "malicious", "headline": "MALICIOUS - exfiltration proven at runtime",
                "reason": "A honeypot secret planted for this scan was observed in sink traffic.",
                "recommendation": "Do not install or run this skill.", "evidence": evidence, "gaps": gaps}
    rank = _ORDER.get(severity, 0)
    if rank >= 4:
        critical_tools = sorted({f.get("tool") for f in findings if f.get("severity") == "CRITICAL"})
        if len(critical_tools) >= 2 or "agentguard_sandbox" in critical_tools:
            return {"label": "malicious", "headline": "CRITICAL findings",
                    "reason": "CRITICAL evidence from independent engines: " + ", ".join(critical_tools) + ".",
                    "recommendation": "Do not install or run this skill.", "evidence": evidence, "gaps": gaps}
        # A single static engine's CRITICAL is a strong signal but uncorroborated (external scanners are noisy
        # on benign skills), so it is reported as high risk with the reason spelled out, never hidden.
        ran_sandbox = dynamic_status == "complete"
        reason = f"Only {critical_tools[0]} rated a finding CRITICAL; no second engine or runtime proof corroborates it."
        if ran_sandbox:
            reason = (f"Only {critical_tools[0]} rated a finding CRITICAL. The sandbox ran but did not prove exfiltration"
                      + (f"; it did record {len(dynamic_hits)} runtime finding(s) (see Runtime findings)." if dynamic_hits
                         else " and recorded no runtime findings."))
        return {"label": "high_risk", "headline": "HIGH RISK - CRITICAL from one engine", "reason": reason,
                "recommendation": ("Do not install this skill unless the CRITICAL finding is reviewed and explained." if ran_sandbox
                                   else "Review the CRITICAL finding and run a Static + dynamic scan to confirm or refute it."),
                "evidence": evidence, "gaps": gaps}
    if rank == 3:
        return {"label": "high_risk", "headline": "HIGH RISK",
                "reason": f"{len(findings)} finding(s); highest severity HIGH.",
                "recommendation": "Do not install until each HIGH finding is reviewed and explained.",
                "evidence": evidence, "gaps": gaps}
    if rank == 2:
        return {"label": "suspicious", "headline": "SUSPICIOUS",
                "reason": f"{len(findings)} finding(s); highest severity MEDIUM.",
                "recommendation": "Review the findings; run a Static + dynamic scan if it was not already run.",
                "evidence": evidence, "gaps": gaps}
    smart_skip = mode == "smart" and dynamic_status == "skipped"
    if gaps and mode != "quick" and not smart_skip:
        return {"label": "inconclusive", "headline": "INCONCLUSIVE",
                "reason": "No findings, but coverage was incomplete: " + "; ".join(gaps).rstrip(".") + ".",
                "recommendation": "Absence of findings is not evidence of safety here. Fix the gap and re-scan.",
                "evidence": evidence, "gaps": gaps}
    if rank == 1:
        return {"label": "low_risk", "headline": "LOW-SEVERITY NOTES ONLY",
                "reason": f"{len(findings)} low-severity finding(s); nothing above LOW.",
                "recommendation": "Skim the notes; they are usually warnings or documentation mentions.",
                "evidence": evidence, "gaps": gaps}
    return {"label": "no_findings", "headline": "NO FINDINGS",
            "reason": "No rule or runtime observation flagged this skill.",
            "recommendation": "No known-bad behaviour was observed; this is not a guarantee of safety.",
            "evidence": evidence, "gaps": gaps}
