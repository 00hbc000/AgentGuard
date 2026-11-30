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
