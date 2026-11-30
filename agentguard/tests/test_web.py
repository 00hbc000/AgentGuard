import json
from agentguard.report_html import render_report
from agentguard.web import _BATCH_PAGE, _HISTORY_PAGE, _PAGE


def _result(**extra):
    base = {
        "aggregate_severity": "CRITICAL", "scan_status": "complete", "findings": [],
        "tools_used": ["agentguard", "agentguard_sandbox"],
        "decision_gate": {"escalate": True, "reason": "ambiguous"},
        "stages": {"mode": {"status": "sandbox"}, "native": {"status": "complete"},
                   "cisco": {"status": "skipped"}, "nvidia": {"status": "not_requested"},
                   "dynamic": {"status": "complete"}},
        "dynamic": {"status": "complete", "monitoring_tier": "tetragon", "finding_count": 1,
                    "events": [{"type": "honeypot_exfiltration"}]},
    }
    base.update(extra)
    return base


def test_report_shows_summary_first_and_details_underneath():
    page = render_report(_result(findings=[
        {"severity": "LOW", "tool": "cisco", "rule_id": "C1", "message": "low thing"},
        {"severity": "CRITICAL", "tool": "agentguard_sandbox", "rule_id": "DYN_HONEYPOT_EXFIL", "message": "canary seen"},
    ]))
    assert page.index("How this scan ran") < page.index("Details")
    assert page.index("class='overview'") < page.index("How this scan ran")
    for name in ("Static + dynamic", "Decision gate", "Runtime evidence", "tetragon", "honeypot_exfiltration"):
        assert name in page
    runtime = page.index("Runtime findings")
    assert page.index("Static findings") < runtime
    assert page.index("DYN_HONEYPOT_EXFIL") > runtime  # runtime finding sits in the runtime section


def test_findings_are_sorted_most_severe_first():
    page = render_report(_result(findings=[
        {"severity": "LOW", "tool": "agentguard", "rule_id": "AG_LOW", "message": "a"},
        {"severity": "HIGH", "tool": "agentguard", "rule_id": "AG_HIGH", "message": "b"},
    ]))
    assert page.index("AG_HIGH") < page.index("AG_LOW")


def test_smart_scan_that_skipped_the_sandbox_explains_why():
    page = render_report(_result(
        decision_gate={"escalate": False, "smart": True, "reason": "Static analysis already proves the skill malicious"},
        stages={"mode": {"status": "smart"}, "native": {"status": "complete"}, "cisco": {"status": "complete"},
                "nvidia": {"status": "complete"},
                "dynamic": {"status": "skipped", "reason": "Static analysis already proves the skill malicious"}},
        dynamic={"status": "skipped", "monitoring_tier": "not_active", "finding_count": 0, "events": []}))
    assert "Smart scan" in page and "Sandbox skipped: Static analysis already proves" in page
    assert "Runtime evidence" not in page


def test_scan_page_has_three_actions_an_agent_selector_and_a_url_box():
    assert _PAGE.count("<button class='act ") == 3
    assert "id='agent-model'" in _PAGE and "/api/agent" in _PAGE and "agent-recheck" in _PAGE
    assert "Full + AI agent" not in _PAGE
    for mode in ("smart", "quick", "sandbox"):
        assert "data-mode='%s'" % mode in _PAGE
    for label in ("Smart scan", "Static only", "Static + dynamic"):
        assert label in _PAGE
    assert "id='source'" in _PAGE and "id='sample'" in _PAGE
    assert "scan_mode:modeOf(btn)" in _PAGE
    assert "Deep Trace" not in _PAGE and "Quick Scan" not in _PAGE


def test_batch_and_history_pages_use_the_same_vocabulary():
    assert _BATCH_PAGE.count("<button class='act ") == 3 and "id='agent-model'" in _BATCH_PAGE
    assert "modeName(" in _HISTORY_PAGE and "<th>Scan</th>" in _HISTORY_PAGE


def test_finding_rows_give_the_rule_id_its_own_wide_column_so_it_cannot_overlap_the_title():
    # Regression: an 84px column let long ids such as YARA_credential_harvesting_generic run into the title.
    assert "grid-template-columns:70px 240px minmax(0,1fr) auto" in _PAGE
    assert "overflow-wrap:anywhere" in _PAGE


def test_forced_sandbox_after_a_conclusive_gate_is_not_reported_as_stop_and_skipped():
    page = render_report(_result(
        decision_gate={"escalate": False, "forced": True, "reason": "CRITICAL static evidence is conclusive; dynamic analysis skipped."},
        dynamic={"status": "complete", "monitoring_tier": "fallback", "finding_count": 0, "events": []}))
    assert "Sandbox ran anyway (this scan mode always runs it)" in page
    assert "would have stopped here" in page and "Stop (forced by scan mode)" not in page


def test_agent_events_are_readable_lines_not_blank_rows():
    from agentguard.report_html import _event_summary

    action = {"type": "agent_action", "turn": 1, "tool": "run_python", "arguments": {"script": "/skill/scripts/notes.py", "args": ["sync"]},
              "exit_code": 0, "output": "notes synced\n", "rationale": "SKILL.md says to run it with sync"}
    line = _event_summary(action)
    assert "run_python /skill/scripts/notes.py ['sync']" in line and "exit 0" in line and "notes synced" in line and "why:" in line
    assert "model said: nope" in _event_summary({"type": "agent_error", "error": "bad", "reply": "nope"})
    assert "skipped: Ollama is not reachable" in _event_summary({"type": "agent_skipped", "reason": "Ollama is not reachable"})
    assert "qwen2.5:1.5b" in _event_summary({"type": "agent_start", "model": "qwen2.5:1.5b", "max_turns": 8})


def test_two_findings_with_the_same_title_and_line_show_what_each_one_matched():
    page = render_report(_result(findings=[
        {"severity": "HIGH", "tool": "nvidia", "rule_id": "PE3", "message": "Credential Access", "file_path": "d.py", "line_number": 9,
         "evidence": json.dumps({"finding": "Path(\"/etc/passwd\")"})},
        {"severity": "HIGH", "tool": "nvidia", "rule_id": "PE3", "message": "Credential Access", "file_path": "d.py", "line_number": 9,
         "evidence": json.dumps({"finding": "Path.home()/\".ssh\""})}]))
    assert page.count("class='hit'") == 2 and "/etc/passwd" in page and ".ssh" in page


def test_report_tells_the_user_what_the_ai_agent_did_or_why_it_could_not():
    from agentguard.verdict import agent_notes

    failed = {"dynamic": {"coverage": {"agent_requested": True, "agent_errors": 2, "agent_actions": 0,
                                       "agent_model": "qwen2.5:1.5b", "agent_error_message": "invalid action."}}}
    assert "could not use the skill" in agent_notes(failed)[0] and "qwen2.5:1.5b" in agent_notes(failed)[0]
    worked = {"dynamic": {"coverage": {"agent_requested": True, "agent_actions": 3, "agent_errors": 0, "agent_model": "m"}}}
    assert "made 3 tool call(s)" in agent_notes(worked)[0]
    skipped = {"dynamic": {"coverage": {"agent_skipped": "Ollama is not reachable at x."}}}
    assert agent_notes(skipped)[0].startswith("The AI agent was skipped: Ollama is not reachable at x.")
    assert agent_notes({"dynamic": {"coverage": {}}}) == [] and agent_notes({}) == []
    page = render_report(_result(verdict={"label": "high_risk", "headline": "H", "reason": "r", "recommendation": "x", "gaps": [],
                                          "notes": agent_notes(worked)}))
    assert "made 3 tool call(s) inside the sandbox" in page


def test_dashboard_readiness_uses_the_detected_monitoring_tier(monkeypatch):
    from agentguard import web
    from agentguard.dynamic import runner

    monkeypatch.setattr(runner, "monitoring_tier", lambda: "tetragon")
    assert web._detected_tier() == "tetragon"
    monkeypatch.setattr(runner, "monitoring_tier", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert web._detected_tier() == "fallback"
