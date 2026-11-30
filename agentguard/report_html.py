"""HTML rendering of a scan report (used by the dashboard and the downloadable report).

Written without nested same-quote f-strings so it parses on Python 3.11 as well as 3.12+.
"""
from __future__ import annotations

import html
import json
from collections import Counter
from typing import Any

from .dynamic.collector import CATEGORY_LABELS, event_category

_VERDICT_CLASS = {"malicious": "critical", "high_risk": "high", "suspicious": "medium",
                  "inconclusive": "info", "no_findings": "low", "low_risk": "low"}
ENGINE_NAMES = {"agentguard": "Native rules", "cisco": "Cisco", "nvidia": "NVIDIA", "agentguard_sandbox": "Sandbox"}
MODE_NAMES = {"quick": "Static only", "smart": "Smart scan", "sandbox": "Static + dynamic",
              "deep": "Static + dynamic + AI agent"}
_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
_MONITOR_LABELS = {"sink": "Controlled sink", "guard": "Python runtime guard", "strace": "strace syscall trace",
                   "tetragon": "Tetragon (eBPF)", "agent": "LLM agent"}
_COVERAGE_LABELS = {"commands_run": "Commands run", "entrypoint_found": "Entrypoint found",
                    "no_entrypoint": "No runnable entrypoint", "trace_available": "strace available",
                    "guard_enabled": "Runtime guard enabled", "agent_requested": "AI agent requested",
                    "agent_actions": "AI agent actions", "agent_errors": "AI agent errors",
                    "agent_error_message": "AI agent problem", "agent_skipped": "AI agent skipped (reason)",
                    "agent_model": "AI agent model"}


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value))


def _truncate(value: object, limit: int = 300) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "..."


def _finding_card(item: dict[str, Any]) -> str:
    """One finding as a collapsed row: severity, rule and message visible, everything else on click."""
    severity = str(item.get("severity", "INFO")).lower()
    path = item.get("file_path") or "package"
    if item.get("line_number"):
        path = "%s:%s" % (path, item["line_number"])
    hint = _evidence_hint(item)
    body = ""
    if item.get("description"):
        body += "<p>%s</p>" % esc(item["description"])
    if item.get("remediation"):
        body += "<p><strong>Remediation:</strong> %s</p>" % esc(item["remediation"])
    if item.get("evidence"):
        body += "<div class='label'>Evidence</div><div class='code'>%s</div>" % esc(item["evidence"])
    raw = item.get("raw") or {}
    if raw:
        body += "<details><summary>Raw %s finding</summary><div class='code'>%s</div></details>" % (
            esc(item.get("tool")), esc(json.dumps(raw, indent=2)))
    confidence = item.get("confidence")
    body += "<p class='meta'>Confidence: %s &middot; Fingerprint: <span class='fingerprint'>%s</span></p>" % (
        esc(confidence if confidence is not None else "not provided"), esc(item.get("fingerprint")))
    return (
        "<details class='finding %s'><summary><span class='sev'>%s</span><span class='rule'>%s</span>"
        "<span class='msg'>%s</span><span class='meta'>%s &middot; %s</span></summary>"
        "<div class='finding-body'>%s</div></details>"
    ) % (esc(severity), esc(severity.upper()), esc(item.get("rule_id")),
         esc(item.get("message") or "Finding") + ("<code class='hit'>%s</code>" % esc(hint) if hint else ""),
         esc(ENGINE_NAMES.get(str(item.get("tool")), item.get("tool"))), esc(path), body)


def _agent_summary(event: dict[str, Any]) -> str | None:
    """One readable line per AI-agent event (what it asked for, what happened)."""
    kind = event.get("type")
    if kind == "agent_start":
        return "model=%s turns<=%s" % (event.get("model"), event.get("max_turns"))
    if kind == "agent_requested":
        return "model=%s endpoint=%s" % (event.get("model"), event.get("endpoint"))
    if kind == "agent_skipped":
        return "skipped: %s" % _truncate(event.get("reason"), 200)
    if kind == "agent_nudge":
        return "sent back to work: %s" % event.get("reason")
    if kind == "agent_stop":
        return "stopped: %s" % event.get("reason")
    if kind == "agent_limit":
        return "stopped at the %s-turn limit" % event.get("max_turns")
    if kind == "agent_error":
        text = "error: %s" % _truncate(event.get("error") or event.get("message"), 200)
        if event.get("reply"):
            text += "  model said: %s" % _truncate(event.get("reply"), 160)
        return text
    if kind == "agent_action":
        args = event.get("arguments") or {}
        target = args.get("script") or args.get("path") or ""
        extra = " %s" % args["args"] if args.get("args") else ""
        line = "turn %s: %s %s%s" % (event.get("turn"), event.get("tool"), target, extra)
        if event.get("timed_out"):
            line += "  -> timed out (still running after 30 s)"
        elif event.get("exit_code") is not None:
            line += "  -> exit %s" % event.get("exit_code")
        if event.get("output"):
            line += ": %s" % _truncate(str(event["output"]).strip().replace("\n", " | "), 160)
        if event.get("rationale"):
            line += "  (why: %s)" % _truncate(event["rationale"], 120)
        return line
    return None


def _evidence_hint(item: dict[str, Any]) -> str:
    """The matched text, when the engine reports one: tells apart two findings with the same title and line."""
    evidence = item.get("evidence")
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence)
        except ValueError:
            return ""
    if isinstance(evidence, dict):
        for key in ("finding", "match", "matched"):
            value = evidence.get(key)
            if isinstance(value, str) and value.strip():
                hint = " ".join(value.split())
                shown = " ".join(str(item.get("message") or "").split())
                # Skip it when the title already says it (an engine that repeats its message as the "match").
                if hint in shown or shown in hint or hint[:40] in shown:
                    return ""
                return _truncate(hint, 70)
    return ""


def _tetragon_summary(event: dict[str, Any]) -> str:
    command = ("%s %s" % (event.get("binary") or "?", event.get("arguments") or "")).strip()
    line = "%s %s" % (event.get("kind") or "event", _truncate(command, 200))
    if event.get("function"):
        line += " (%s)" % event["function"]
    if event.get("uid") is not None:
        line += "  uid=%s" % event["uid"]
    if event.get("parent"):
        line += "  started by %s" % event["parent"]
    return line


def _event_summary(event: dict[str, Any]) -> str:
    agent_line = _agent_summary(event)
    if agent_line is not None:
        return agent_line
    if event.get("type") == "tetragon" and "binary" in event:
        return _tetragon_summary(event)
    keys = ("host", "destination", "path", "url", "method", "bytes", "command", "cwd", "exit_code", "api", "args",
            "address", "port", "external", "source", "reason", "timed_out", "stdout", "stderr", "error")
    parts = []
    for key in keys:
        if event.get(key) not in (None, "", [], False):
            parts.append("%s=%s" % (key, _truncate(event[key], 160)))
    hits = event.get("canary_hits") or event.get("canary_in_output") or []
    if hits:
        parts.append("canaries=" + ", ".join(sorted({str(hit.get("name")) for hit in hits if isinstance(hit, dict)})))
    return "  ".join(parts)


def _evidence_panel(dynamic: dict[str, Any]) -> str:
    events = dynamic.get("events") or []
    groups: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        groups.setdefault(event_category(event), []).append(event)
    counts = dynamic.get("evidence_counts") or {key: len(value) for key, value in groups.items()}
    monitors = dynamic.get("monitors") or {}
    coverage = dynamic.get("coverage") or {}
    monitor_html = "".join(
        "<span class='tool %s'>%s: %s</span>" % ("on" if enabled else "off", esc(_MONITOR_LABELS.get(name, name)),
                                                  "active" if enabled else "no evidence")
        for name, enabled in monitors.items())
    coverage_html = "".join(
        "<li>%s: <strong>%s</strong></li>" % (esc(_COVERAGE_LABELS.get(name, name)), esc(value))
        for name, value in coverage.items())
    count_html = "".join(
        "<span class='tool'>%s: %s</span>" % (esc(CATEGORY_LABELS.get(name, name)), esc(count))
        for name, count in counts.items()) or "<span class='muted'>No runtime events were recorded.</span>"
    # Events recorded after the AI agent started belong to its run (the scripted run is first).
    agent_start = min((e["ts"] for e in events if e.get("type") == "agent_start" and isinstance(e.get("ts"), (int, float))), default=None)

    def phase(item: dict[str, Any]) -> str:
        ts = item.get("ts")
        if agent_start is None or not isinstance(ts, (int, float)) or item.get("type") in ("agent_start", "agent_action"):
            return ""
        return " <span class='muted'>[AI agent run]</span>" if ts >= agent_start else " <span class='muted'>[scripted run]</span>"

    group_html = ""
    for category in CATEGORY_LABELS:
        items = groups.get(category)
        if not items:
            continue
        lines = "".join(
            "<div class='evline'><strong>%s</strong> %s%s</div>" % (esc(item.get("type")), esc(_event_summary(item)), phase(item))
            for item in items[:200])
        group_html += "<details%s><summary>%s (%d)</summary><div class='evlist'>%s</div></details>" % (
            " open" if category in {"sink", "honeypot"} else "", esc(CATEGORY_LABELS[category]), len(items), lines)
    raw = "<details><summary>All runtime events (raw JSON)</summary><div class='code'>%s</div></details>" % esc(
        json.dumps(events, indent=2))
    return (
        "<p><strong>Status:</strong> %s &middot; <strong>Monitoring tier:</strong> %s &middot; "
        "<strong>Runtime findings:</strong> %s</p><p class='muted'>%s</p>"
        "<div class='toollist'>%s</div><ul class='cov'>%s</ul>"
        "<div class='label' style='margin-top:12px'>Evidence by source</div><div class='toollist'>%s</div>%s%s"
    ) % (esc(dynamic.get("status")), esc(dynamic.get("monitoring_tier")), esc(dynamic.get("finding_count")),
         esc(dynamic.get("error") or "No dynamic error"), monitor_html, coverage_html, count_html, group_html, raw)


def _remediation_list(findings: list[dict[str, Any]]) -> str:
    seen: dict[str, list[str]] = {}
    for item in findings:
        text = item.get("remediation")
        if text:
            seen.setdefault(str(text), []).append(str(item.get("rule_id")))
    return "".join("<li>%s <span class='meta'>(%s)</span></li>" % (esc(text), esc(", ".join(sorted(set(rules)))))
                   for text, rules in seen.items())


def _section(title: str, count: str, body: str, *, open_: bool = False) -> str:
    return "<details class='section'%s><summary><span>%s</span><span class='count'>%s</span></summary>%s</details>" % (
        " open" if open_ else "", esc(title), esc(count), body)


def _engine_rows(result: dict[str, Any], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    stages = result.get("stages", {})
    rows = []
    for tool, stage in (("agentguard", "native"), ("cisco", "cisco"), ("nvidia", "nvidia"), ("agentguard_sandbox", "dynamic")):
        mine = [item for item in findings if item.get("tool") == tool]
        top = max((str(item.get("severity", "INFO")).upper() for item in mine), key=lambda v: _RANK.get(v, 0), default="")
        status = (stages.get(stage) or {}).get("status", "not_requested")
        reason = (stages.get(stage) or {}).get("reason") or ""
        if tool == "agentguard_sandbox" and status == "unknown":
            status = "not_requested"
        rows.append({"tool": tool, "status": status, "count": len(mine), "top": top, "reason": reason})
    return rows


_STATUS_TEXT = {"complete": "ran", "completed": "ran", "skipped": "skipped", "failed": "failed",
                "not_requested": "not run", "unknown": "not run"}


def render_report(result: dict[str, Any]) -> str:
    findings = sorted(result.get("findings", []),
                      key=lambda item: -_RANK.get(str(item.get("severity", "INFO")).upper(), 0))
    severity_counts = Counter(str(item.get("severity", "INFO")).lower() for item in findings)
    max_severity = result.get("aggregate_severity", "INFO")
    status = result.get("scan_status", "unknown")
    gate = result.get("decision_gate")
    dynamic = result.get("dynamic")
    stages = result.get("stages", {})
    mode = stages.get("mode", {}).get("status", "quick")
    verdict = result.get("verdict") or {}
    label = verdict.get("label")
    runtime = [item for item in findings if item.get("tool") == "agentguard_sandbox"]
    static = [item for item in findings if item.get("tool") != "agentguard_sandbox"]
    mode_name = MODE_NAMES.get(mode, mode)

    # ---- 1. summary: verdict + numbers
    if verdict:
        gaps = "".join("<li>%s</li>" % esc(gap) for gap in verdict.get("gaps", []))
        gaps += "".join("<li>%s</li>" % esc(note) for note in verdict.get("notes", []))
        hero = (
            "<div class='hero verdict %s'><div class='label'>%s</div><h2>%s</h2>"
            "<p>%s</p><p class='muted'>%s</p>%s</div>"
        ) % (_VERDICT_CLASS.get(label, "info"), esc(mode_name), esc(verdict.get("headline")), esc(verdict.get("reason")),
             esc(verdict.get("recommendation")), ("<ul class='cov gaps'>%s</ul>" % gaps) if gaps else "")
    else:
        hero = ("<div class='hero'><div class='label'>%s</div><h2>%s</h2>"
                "<p class='muted'>%d findings &middot; %s</p></div>") % (esc(mode_name), esc(max_severity), len(findings), esc(status))
    stat = "<div class='stat %s'><span class='label'>%s</span><span class='value'>%s</span></div>"
    low = severity_counts.get("low", 0) + severity_counts.get("info", 0)
    overview = "<section class='overview'>%s%s%s%s%s%s</section>" % (
        hero, stat % ("", "Findings", len(findings)), stat % ("critical", "Critical", severity_counts.get("critical", 0)),
        stat % ("high", "High", severity_counts.get("high", 0)), stat % ("medium", "Medium", severity_counts.get("medium", 0)),
        stat % ("low", "Low / info", low))

    # ---- 2. how the scan ran
    rows = _engine_rows(result, findings)
    table_rows = "".join(
        "<tr><td><strong>%s</strong></td><td><span class='pill %s'>%s</span>%s</td><td>%s</td><td>%s</td></tr>" % (
            esc(ENGINE_NAMES[row["tool"]]),
            "complete" if row["status"] in ("complete", "completed") else ("failed" if row["status"] == "failed" else "cancelled"),
            esc(_STATUS_TEXT.get(row["status"], row["status"])),
            (" <span class='meta'>%s</span>" % esc(_truncate(row["reason"], 140))) if row["reason"] else "",
            row["count"] if row["status"] not in ("not_requested", "skipped") else "-",
            esc(row["top"] or "-"))
        for row in rows if not (row["tool"] == "agentguard_sandbox" and row["status"] == "not_requested" and mode == "quick"))
    dyn_stage = stages.get("dynamic") or {}
    if mode == "quick":
        flow = "Static only: nothing was executed."
    elif dyn_stage.get("status") == "failed":
        flow = "The sandbox was needed but could not run: %s" % (dyn_stage.get("reason") or "unknown error")
    elif dyn_stage.get("status") == "skipped":
        flow = "Sandbox skipped: %s" % ((gate or {}).get("reason") or dyn_stage.get("reason") or "")
    elif gate and gate.get("forced"):
        flow = "Sandbox ran because %s always runs it." % mode_name
    elif gate and gate.get("reason"):
        flow = "Sandbox ran: %s" % gate.get("reason")
    else:
        flow = ""
    how = (
        "<section class='panel how'><h3>How this scan ran</h3><table class='engines'><tr><th>Stage</th><th>Result</th>"
        "<th>Findings</th><th>Highest</th></tr>%s</table>%s</section>"
    ) % (table_rows, ("<p class='muted' style='margin:10px 0 0'>%s</p>" % esc(flow)) if flow else "")

    # ---- 3. details underneath
    def findings_list(items: list[dict[str, Any]], empty: str) -> str:
        return "<div class='findings'>%s</div>" % ("".join(_finding_card(item) for item in items) or "<p class='muted'>%s</p>" % esc(empty))

    details = "<h2 class='details-title'>Details</h2>"
    details += _section("Static findings", str(len(static)), findings_list(static, "No static findings."), open_=bool(static) and len(static) <= 12)
    if dynamic is not None or runtime:
        details += _section("Runtime findings", str(len(runtime)),
                            findings_list(runtime, "No runtime findings. See the runtime evidence section for coverage."),
                            open_=bool(runtime))
    if dynamic and dynamic.get("status") not in ("skipped", "error"):
        details += _section("Runtime evidence", str(dynamic.get("finding_count", 0)), _evidence_panel(dynamic))
    if gate:
        ran = dynamic and dynamic.get("status") not in ("skipped", "error")
        if gate.get("forced") and not gate.get("escalate") and ran:
            headline = "Sandbox ran anyway (this scan mode always runs it)"
            why = str(gate.get("reason") or "").replace("; dynamic analysis skipped", "").rstrip(".")
            reason = "Left to itself, the gate would have skipped the sandbox because: " + why + "."
        else:
            headline = ("Escalate" if gate.get("escalate") else "Stop") + (" (forced by scan mode)" if gate.get("forced") else "")
            reason = str(gate.get("reason") or "")
        details += _section("Decision gate", "forced" if gate.get("forced") and not gate.get("escalate") and ran
                            else "escalate" if gate.get("escalate") or ran else "stop",
                            "<p><strong>%s</strong></p><p class='muted'>%s</p>" % (esc(headline), esc(reason)))
    remediation = _remediation_list(findings)
    if remediation:
        details += _section("Remediation", "", "<ul class='cov'>%s</ul>" % remediation)
    ingestion = (stages.get("ingestion") or {}).get("details") or {}
    source_lines = "".join(
        "%s: %s<br>" % (esc(key), esc(ingestion[key]))
        for key in ("kind", "url", "branch", "subpath", "commit_sha", "files", "symlinks_removed") if ingestion.get(key) not in (None, ""))
    versions = ", ".join("%s %s" % (esc(name), esc(value)) for name, value in (result.get("tool_versions") or {}).items())
    details += _section("Scan information", "", "<p class='meta'>%sScan ID: %s<br>Engines: %s</p>" % (
        source_lines, esc(result.get("scan_id")), versions))
    return overview + how + details
