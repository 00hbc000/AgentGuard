from agentguard.gate import decide
from agentguard.models import Finding
from agentguard.verdict import build_verdict


def payload(severity="INFO", findings=(), mode="quick", dynamic_stage=None, coverage=None, status="complete", reason=None):
    stages = {"mode": {"status": mode}}
    dynamic = None
    if dynamic_stage:
        stages["dynamic"] = {"status": dynamic_stage, "reason": reason}
        dynamic = {"coverage": coverage or {}, "monitoring_tier": "fallback"}
    return {"findings": list(findings), "aggregate_severity": severity, "stages": stages,
            "dynamic": dynamic, "scan_status": status}


def finding(rule, tool="agentguard", severity="HIGH"):
    return {"rule_id": rule, "tool": tool, "severity": severity}


def test_proven_exfiltration_is_malicious():
    verdict = build_verdict(payload("CRITICAL", [finding("DYN_HONEYPOT_EXFIL", "agentguard_sandbox", "CRITICAL")],
                                    "sandbox", "complete", {"commands_run": 1}))
    assert verdict["label"] == "malicious" and "proven" in verdict["headline"].lower()


def test_severity_maps_to_labels():
    assert build_verdict(payload("HIGH", [finding("AG001")]))["label"] == "high_risk"
    assert build_verdict(payload("MEDIUM", [finding("AG005", severity="MEDIUM")]))["label"] == "suspicious"
    assert build_verdict(payload("LOW", [finding("AG008", severity="LOW")]))["label"] == "low_risk"
    assert build_verdict(payload())["label"] == "no_findings"


def test_sandbox_with_no_commands_run_is_inconclusive_not_safe():
    verdict = build_verdict(payload("INFO", mode="sandbox", dynamic_stage="complete", coverage={"commands_run": 0}))
    assert verdict["label"] == "inconclusive"
    assert "no commands" in verdict["reason"]


def test_failed_sandbox_is_inconclusive_and_says_why():
    verdict = build_verdict(payload("INFO", mode="sandbox", dynamic_stage="failed", reason="kubectl missing", status="error"))
    assert verdict["label"] == "inconclusive" and "kubectl missing" in verdict["reason"]


def test_sandbox_that_ran_commands_and_found_nothing_is_no_findings():
    verdict = build_verdict(payload("INFO", mode="sandbox", dynamic_stage="complete", coverage={"commands_run": 2}))
    assert verdict["label"] == "no_findings"


def test_gate_escalates_clean_skill_that_ships_scripts():
    assert decide([], has_executable_content=True).escalate
    assert not decide([]).escalate


def test_gate_stops_on_critical_only_when_two_engines_agree_like_the_verdict():
    def critical(tool):
        return Finding(tool=tool, finding_id="1", rule_id="R", category="c", severity="CRITICAL", message="m")

    assert not decide([critical("cisco"), critical("nvidia")], has_executable_content=True).escalate
    assert decide([critical("nvidia")], has_executable_content=True).escalate  # same bar as build_verdict's "malicious"


def test_critical_from_a_single_engine_is_high_risk_not_malicious():
    # External scanners are noisy on benign skills (observed on anthropics/skills): one engine alone is not proof.
    one = build_verdict(payload("CRITICAL", [finding("X1", tool="cisco", severity="CRITICAL"),
                                             finding("X2", tool="nvidia", severity="HIGH")]))
    assert one["label"] == "high_risk" and "cisco" in one["reason"] and "no second engine" in one["reason"]


def test_critical_from_two_engines_is_malicious():
    two = build_verdict(payload("CRITICAL", [finding("X1", tool="cisco", severity="CRITICAL"),
                                             finding("TT3", tool="nvidia", severity="CRITICAL")]))
    assert two["label"] == "malicious" and "cisco" in two["reason"] and "nvidia" in two["reason"]


def test_single_critical_after_a_sandbox_run_does_not_tell_the_user_to_run_the_sandbox():
    before = build_verdict(payload("CRITICAL", [finding("TT3", "nvidia", "CRITICAL")], "sandbox"))
    assert "Static + dynamic" in before["recommendation"]  # static-only: running the sandbox is the right next step
    after = build_verdict(payload("CRITICAL", [finding("TT3", "nvidia", "CRITICAL"),
                                               finding("DYN_EGRESS_ATTEMPT", "agentguard_sandbox", "HIGH")],
                                  "sandbox", "complete", {"commands_run": 1}))
    assert after["label"] == "high_risk"
    assert "Static + dynamic" not in after["recommendation"]
    assert "did not prove exfiltration" in after["reason"] and "1 runtime finding" in after["reason"]
