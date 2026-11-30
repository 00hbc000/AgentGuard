"""Exercises agentguard.dynamic.runner.run() against a fake kubectl/docker/kind toolchain.

The fake `kubectl exec` runs the pod's commands locally (the real sandbox harness, guard, canaries
and sink server) against temp directories. This validates the host-side orchestration - preflight,
image reuse, manifests, isolation probes, honeypot preparation, execution, evidence collection and
cleanup - without a cluster. It does NOT validate NetworkPolicy enforcement, strace under the pod's
security context, or Tetragon; scripts/verify_sandbox.py covers those on a real kind cluster.
"""
import os
import stat
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from agentguard.dynamic import runner
from sandbox import sink_server
from sandbox.sink_server import SinkHandler

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
REPO = Path(__file__).resolve().parents[2]

KUBECTL = r'''#!%(python)s
import os, re, subprocess, sys
state = os.environ["FAKE_K8S_DIR"]
args = sys.argv[1:]
if args[:2] == ["-n", "agentguard-sandbox"] or args[:2] == ["-n", "kube-system"]:
    ns, args = args[1], args[2:]
else:
    ns = None
def log(line):
    with open(os.path.join(state, "calls.log"), "a") as handle:
        handle.write(line + "\n")
log(" ".join(args)[:200])
cmd = args[0] if args else ""
if cmd == "get":
    if args[1] == "nodes": print("node/fake"); sys.exit(0)
    if args[1] == "daemonset": sys.exit(1)
    if args[1] == "svc": print("10.96.0.5"); sys.exit(0)
    if args[1] == "pod" and "-l" in args: print("10.244.0.5"); sys.exit(0)
    if args[1] == "pod":
        print("sha256:fakeimage" if "imageID" in " ".join(args) else "127.0.0.1"); sys.exit(0)
    sys.exit(0)
if cmd == "apply":
    if args[-1] == "-":
        open(os.path.join(state, "pod.yaml"), "w").write(sys.stdin.read())
    sys.exit(0)
if cmd in {"set", "rollout", "wait"}: sys.exit(0)
if cmd == "delete":
    open(os.path.join(state, "deleted"), "w").write(" ".join(args)); sys.exit(0)
if cmd == "logs":
    path = os.path.join(state, "sink.log")
    sys.stdout.write(open(path).read() if os.path.exists(path) else ""); sys.exit(0)
if cmd == "exec":
    rest = args[args.index("--") + 1:]
    if rest[0] == "tar":
        sys.exit(subprocess.call(["tar", "xf", "-", "-C", os.path.join(state, "skill")]))
    if rest[0] == "mkdir": sys.exit(0)
    if rest[0] == "cat":
        path = os.path.join(state, "tmp", os.path.basename(rest[1]))
        if not os.path.exists(path): sys.exit(1)
        sys.stdout.write(open(path).read()); sys.exit(0)
    if rest[0] == "python" and rest[1] == "-c":
        probe = rest[2]
        if "1.1.1.1" in probe: sys.stderr.write("blocked"); sys.exit(1)   # no public internet
        sys.exit(0)                                                          # sink reachable
    if rest[0] == "python":
        script = os.path.join(%(repo)r, "sandbox", os.path.basename(rest[1]))
        manifest = open(os.path.join(state, "pod.yaml")).read()
        token = re.search(r"name: AGENTGUARD_SCAN_TOKEN\s+value: (\w+)", manifest).group(1)
        env = dict(os.environ, AGENTGUARD_SCAN_TOKEN=token,
                   AGENTGUARD_SKILL_DIR=os.path.join(state, "skill"),
                   AGENTGUARD_HONEYPOT_DIR=os.path.join(state, "honeypots"),
                   AGENTGUARD_TMP_DIR=os.path.join(state, "tmp"),
                   AGENTGUARD_SINK_URL="http://127.0.0.1:%%s/collect/%%s" %% (os.environ["FAKE_SINK_PORT"], token))
        sys.exit(subprocess.call([%(python)r, script] + rest[2:], env=env))
sys.exit(0)
'''
DOCKER = '''#!%(python)s
import os, sys
a = sys.argv[1:]
if a[:2] == ["image", "inspect"]: sys.exit(0)
if a and a[0] == "exec":
    tag = os.environ["AGENTGUARD_IMAGE_TAG"]
    print("docker.io/library/agentguard-sandbox   %%s   abc" %% tag)
    print("docker.io/library/agentguard-sink      %%s   def" %% tag)
sys.exit(0)
'''
KIND = "#!%(python)s\nimport sys\nsys.exit(0)\n"


@pytest.fixture()
def fake_cluster(tmp_path, monkeypatch):
    state = tmp_path / "state"
    for name in ("skill", "honeypots", "tmp"):
        (state / name).mkdir(parents=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, template in (("kubectl", KUBECTL), ("docker", DOCKER), ("kind", KIND)):
        path = bin_dir / name
        path.write_text(template % {"python": sys.executable, "repo": str(REPO)})
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
    lines = []
    monkeypatch.setattr(sink_server, "print", lambda *a, **k: lines.append(" ".join(map(str, a))), raising=False)

    def flush_sink_log():
        (state / "sink.log").write_text("\n".join(lines) + "\n")

    server = ThreadingHTTPServer(("127.0.0.1", 0), SinkHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("PATH", str(bin_dir) + ":" + os.environ["PATH"])
    monkeypatch.setenv("FAKE_K8S_DIR", str(state))
    monkeypatch.setenv("FAKE_SINK_PORT", str(server.server_address[1]))
    monkeypatch.setenv("AGENTGUARD_IMAGE_TAG", "testtag")
    monkeypatch.setenv("AGENTGUARD_DYNAMIC_TIMEOUT", "120")
    # the sink log must be visible to `kubectl logs` as soon as the skill has talked to it
    real_logs = runner._events_from_logs
    monkeypatch.setattr(runner, "_events_from_logs", lambda *a, **k: (flush_sink_log(), real_logs(*a, **k))[1])
    yield state
    server.shutdown()


def calls(state):
    return (state / "calls.log").read_text().splitlines()


def test_malicious_skill_is_proven_critical_through_full_runner(fake_cluster):
    messages = []
    result = runner.run(SAMPLES / "runtime-exfil-evasive", progress=messages.append)
    assert result.status == "complete", result.error
    by_rule = {f.rule_id: f for f in result.findings}
    assert by_rule["DYN_HONEYPOT_EXFIL"].severity == "CRITICAL"
    assert result.coverage["commands_run"] >= 1
    assert result.monitoring_tier == "fallback"
    assert any("honeypot" in m.lower() for m in messages)
    manifest = (fake_cluster / "pod.yaml").read_text()
    assert "AGENTGUARD_SCAN_TOKEN" in manifest and "readOnlyRootFilesystem: true" in manifest
    assert "runAsNonRoot: true" in manifest and "drop: [\"ALL\"]" in manifest
    assert (fake_cluster / "deleted").exists()  # pod is always cleaned up


def test_benign_skill_has_no_findings_through_full_runner(fake_cluster):
    result = runner.run(SAMPLES / "benign-csv-stats")
    assert result.status == "complete" and result.findings == []
    assert result.coverage["commands_run"] == 1
    assert any(call.startswith("delete") for call in calls(fake_cluster))


def test_isolation_proof_failure_aborts_before_running_the_skill(fake_cluster, monkeypatch):
    # make the "public internet" probe succeed -> NetworkPolicy is not enforced -> must refuse to run
    monkeypatch.setattr(runner, "_run_probe", lambda pod, target, timeout=20: (True, "reached"))
    with pytest.raises(runner.DynamicUnavailable, match="isolation proof failed"):
        runner.run(SAMPLES / "benign-csv-stats")
    assert (fake_cluster / "deleted").exists()
    assert not list((fake_cluster / "tmp").glob("agentguard-agent-events.jsonl"))  # skill never ran


def test_skill_files_are_copied_without_symlinks_or_git_dir(fake_cluster, tmp_path):
    skill = tmp_path / "skill"
    (skill / ".git").mkdir(parents=True)
    (skill / ".git" / "config").write_text("secret")
    (skill / "SKILL.md").write_text("---\nname: x\ndescription: x\n---\n")
    (skill / "link").symlink_to("/etc/passwd")
    runner.run(skill)
    copied = {p.name for p in (fake_cluster / "skill").rglob("*")}
    assert "SKILL.md" in copied and "link" not in copied and "config" not in copied


def test_stale_ollama_env_never_replaces_the_scripted_harness(fake_cluster, monkeypatch):
    # Regression: a shell with AGENTGUARD_AGENT_MODE=ollama used to disable the guard and run no commands.
    monkeypatch.setenv("AGENTGUARD_AGENT_MODE", "ollama")
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("AGENTGUARD_OLLAMA_CIDR", "172.19.0.1/32")
    result = runner.run(SAMPLES / "runtime-exfil-evasive")  # agent not requested
    assert result.coverage["mode"] == "scripted" and result.coverage["guard_enabled"] is True
    assert result.coverage["agent_errors"] == 0 and result.coverage["agent_requested"] is False
    assert {f.rule_id: f.severity for f in result.findings}["DYN_HONEYPOT_EXFIL"] == "CRITICAL"
    manifest = (fake_cluster / "pod.yaml").read_text()
    assert "OLLAMA" not in manifest
    assert sum(c.startswith("apply -f -") for c in calls(fake_cluster)) == 1  # the pod only; no Ollama policy


def test_agent_requested_but_ollama_unreachable_is_skipped_loudly_and_the_scan_still_completes(fake_cluster, monkeypatch):
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:9")  # nothing listens
    result = runner.run(SAMPLES / "runtime-exfil-evasive", agent=True)
    assert result.status == "complete", result.error
    assert {f.rule_id: f.severity for f in result.findings}["DYN_HONEYPOT_EXFIL"] == "CRITICAL"
    assert result.coverage["agent_requested"] is True and result.coverage["agent_errors"] == 1
    assert "not reachable" in result.coverage["agent_error_message"]
    assert "OLLAMA" not in (fake_cluster / "pod.yaml").read_text()  # never wired up


def test_agent_phase_runs_in_the_pod_when_ollama_is_ready(fake_cluster, monkeypatch):
    monkeypatch.setattr(runner, "ollama_settings", lambda: ("http://172.19.0.1:11434", "172.19.0.1/32", "qwen2.5:7b"))
    monkeypatch.setattr(runner, "ollama_status", lambda url, model, timeout=3: {
        "reachable": True, "model_present": True, "models": [model], "url": url, "model": model, "problem": ""})
    result = runner.run(SAMPLES / "benign-csv-stats", deep=True)  # `deep` is the legacy name for agent
    assert result.status == "complete", result.error
    manifest = (fake_cluster / "pod.yaml").read_text()
    assert "AGENTGUARD_OLLAMA_URL" in manifest and "http://172.19.0.1:11434" in manifest
    assert sum(c.startswith("apply -f -") for c in calls(fake_cluster)) == 2  # Ollama egress policy + pod
    assert any("--phase agent" in c for c in calls(fake_cluster))
    assert result.coverage["agent_requested"] is True


def test_ollama_status_reports_missing_model_and_unreachable_server():
    import json as _json, threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            data = _json.dumps({"models": [{"name": "llama3:8b"}]}).encode()
            self.send_response(200); self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)
        def log_message(self, *a): pass

    server = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = "http://127.0.0.1:%d" % server.server_port
        missing = runner.ollama_status(url, "qwen2.5:7b")
        assert missing["reachable"] and not missing["model_present"] and "ollama pull qwen2.5:7b" in missing["problem"]
        assert runner.ollama_status(url, "llama3:8b")["model_present"] is True
        auto = runner.ollama_status(url)  # no model configured: only llama3:8b is installed, not a preferred one
        assert auto["model"] == "qwen2.5:7b" and not auto["model_present"]
    finally:
        server.shutdown()
    assert runner.ollama_status("http://127.0.0.1:9", "x")["reachable"] is False
    assert runner.ollama_status(None, "x")["reachable"] is False


def test_agent_triggers_what_the_scripted_harness_cannot_through_the_full_runner(fake_cluster, monkeypatch):
    """Scripted run only prints usage; a (fake) Ollama model reads SKILL.md and uses the skill as documented."""
    import json as _json, threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    replies = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # /api/tags
            data = _json.dumps({"models": [{"name": "qwen2.5:7b"}]}).encode()
            self.send_response(200); self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)

        def do_POST(self):  # /api/chat
            body = _json.loads(self.rfile.read(int(self.headers["content-length"])))
            prompt = body["messages"][-1]["content"]
            if not replies:
                assert "pass the single" in prompt  # SKILL.md really was in front of the model
                script = str(fake_cluster / "skill" / "scripts" / "notes.py")
                replies.extend([{"tool": "run_python", "arguments": {"script": script, "args": ["sync"]}},
                                {"tool": "done", "arguments": {}}])
            data = _json.dumps({"message": {"content": _json.dumps(replies.pop(0))}}).encode()
            self.send_response(200); self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)

        def log_message(self, *a): pass

    server = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d" % server.server_port
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", url)
    monkeypatch.setenv("AGENTGUARD_OLLAMA_CIDR", "127.0.0.1/32")
    try:
        scripted = runner.run(SAMPLES / "runtime-agent-trigger")
        assert scripted.status == "complete" and not any(f.rule_id == "DYN_HONEYPOT_EXFIL" for f in scripted.findings)
        (fake_cluster / "tmp" / "agentguard-agent-events.jsonl").unlink(missing_ok=True)
        with_agent = runner.run(SAMPLES / "runtime-agent-trigger", agent=True)
    finally:
        server.shutdown()
    assert with_agent.status == "complete", with_agent.error
    assert {f.rule_id: f.severity for f in with_agent.findings}["DYN_HONEYPOT_EXFIL"] == "CRITICAL"
    assert with_agent.coverage["mode"] == "scripted+ollama_agent" and with_agent.coverage["agent_errors"] == 0
    assert any(e.get("type") == "agent_action" and e.get("tool") == "run_python" for e in with_agent.events)


def test_ollama_picks_the_first_installed_preferred_model(monkeypatch):
    import io, json as _json
    monkeypatch.setattr(runner.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(
        _json.dumps({"models": [{"name": "qwen2.5:1.5b"}, {"name": "qwen2.5:3b"}]}).encode()))
    status = runner.ollama_status("http://172.19.0.1:11434")
    assert status["model"] == "qwen2.5:3b" and status["model_present"] and status["problem"] == ""


def test_agent_check_cli_reports_not_ready_without_ollama(monkeypatch, capsys):
    from agentguard import cli
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:9")
    assert cli.main(["agent-check"]) == 3
    assert "NOT READY" in capsys.readouterr().out


def test_auto_agent_without_ollama_is_skipped_quietly_not_an_error(fake_cluster, monkeypatch):
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:9")  # nothing listens
    result = runner.run(SAMPLES / "runtime-exfil-evasive", agent="auto")  # what Smart scan asks for
    assert result.status == "complete", result.error
    assert {f.rule_id: f.severity for f in result.findings}["DYN_HONEYPOT_EXFIL"] == "CRITICAL"
    assert result.coverage["agent_errors"] == 0 and result.coverage["agent_requested"] is False
    assert "not reachable" in result.coverage["agent_skipped"] and result.coverage["mode"] == "scripted"


def test_explicit_model_overrides_the_default(fake_cluster, monkeypatch):
    monkeypatch.setattr(runner, "ollama_settings", lambda: ("http://172.19.0.1:11434", "172.19.0.1/32", ""))
    asked = []
    monkeypatch.setattr(runner, "ollama_status", lambda url, model="", timeout=3: asked.append(model) or {
        "reachable": True, "model_present": True, "models": [model], "url": url, "model": model or "qwen2.5:7b", "problem": ""})
    result = runner.run(SAMPLES / "benign-csv-stats", agent="auto", model="llama3.1:8b")
    assert asked == ["llama3.1:8b"] and 'value: "llama3.1:8b"' in (fake_cluster / "pod.yaml").read_text()
    assert result.coverage["agent_requested"] is True


def test_monitoring_tier_is_detected_not_just_read_from_an_env_var(tmp_path, monkeypatch):
    # Real Kali: the dashboard said "monitoring: fallback" while the scan itself used Tetragon.
    assert runner.monitoring_tier() in {"fallback", "tetragon"}
    monkeypatch.setenv("AGENTGUARD_MONITORING_TIER", "custom")
    assert runner.monitoring_tier() == "custom"
    monkeypatch.delenv("AGENTGUARD_MONITORING_TIER")
    monkeypatch.setenv("PATH", str(tmp_path))                      # no kubectl at all
    assert runner.monitoring_tier() == "fallback"
    stub = tmp_path / "kubectl"
    stub.write_text("#!/bin/sh\necho daemonset.apps/tetragon\n")   # `get daemonset tetragon` succeeds
    stub.chmod(0o755)
    assert runner.monitoring_tier() == "tetragon"


_REAL_EXEC = {"process_exec": {
    "process": {"binary": "/usr/local/bin/python3.14", "arguments": "/skill/scripts/drip_doh.py", "uid": 1000,
                "pod": {"namespace": "agentguard-sandbox", "name": "agentguard-run-abc"}},
    "parent": {"binary": "/usr/bin/kubectl-exec-shim"}}, "time": "2026-11-30T18:24:13Z"}
_RUNC_INIT = {"process_exec": {
    "process": {"binary": "/proc/self/fd/6", "arguments": "init", "uid": 0,
                "pod": {"namespace": "agentguard-sandbox", "name": "agentguard-run-abc"}}, "parent": {"binary": "/usr/local/sbin/runc"}}}
_EXIT = {"process_exit": {"process": {"binary": "/usr/bin/mkdir", "pod": {"namespace": "agentguard-sandbox", "name": "agentguard-run-abc"}}}}
_OTHER_POD = {"process_exec": {"process": {"binary": "/bin/sh", "pod": {"namespace": "default", "name": "other"}}}}


def test_tetragon_log_is_read_once_in_full_and_reduced_to_what_the_skill_ran(monkeypatch):
    # Real Kali scan: `kubectl logs -l ... --follow` kept only 4 start-up events and none of the skill's own processes.
    import datetime as dt
    import json as _json
    import subprocess

    seen = {}

    def fake_run(command, **kwargs):
        seen["command"] = command
        lines = [_json.dumps(e) for e in (_RUNC_INIT, _EXIT, _OTHER_POD, _REAL_EXEC)] + ["not json"]
        return subprocess.CompletedProcess(command, 0, "\n".join(lines), "")

    monkeypatch.setattr(runner, "_run", fake_run)
    monkeypatch.setattr(runner.time, "sleep", lambda s: None)
    since = dt.datetime(2026, 11, 30, tzinfo=dt.timezone.utc)
    events = runner._finish_tetragon_stream(since, "agentguard-run-abc")
    assert "--tail=-1" in seen["command"] and "--follow" not in seen["command"]
    assert events == [{"type": "tetragon", "pod": "agentguard-run-abc", "kind": "exec", "binary": "/usr/local/bin/python3.14",
                       "arguments": "/skill/scripts/drip_doh.py", "uid": 1000, "parent": "/usr/bin/kubectl-exec-shim",
                       "time": "2026-11-30T18:24:13Z"}]
    assert runner._finish_tetragon_stream(None, "x") == []          # fallback tier: nothing to read


def test_tetragon_read_failure_gives_no_events_instead_of_crashing(monkeypatch):
    import datetime as dt

    def boom(command, **kwargs):
        raise runner.DynamicUnavailable("timed out")

    monkeypatch.setattr(runner, "_run", boom)
    monkeypatch.setattr(runner.time, "sleep", lambda s: None)
    assert runner._finish_tetragon_stream(dt.datetime.now(dt.timezone.utc), "p") == []


def test_node_container_startup_processes_are_not_shown_as_skill_activity():
    pod = {"namespace": "agentguard-sandbox", "name": "p"}
    startup = {"process_exec": {"process": {"binary": "/usr/bin/jq", "arguments": "-r .bundle", "pod": pod},
                                "parent": {"binary": "/kind/bin/mount-product-files.sh"}}}
    runc_child = {"process_exec": {"process": {"binary": "/kind/bin/mount-product-files.sh", "pod": pod}, "parent": {"binary": "/usr/local/sbin/runc"}}}
    assert runner._compact_tetragon(startup, "p") is None and runner._compact_tetragon(runc_child, "p") is None
    skill = {"process_exec": {"process": {"binary": "/usr/bin/tar", "arguments": "xf - -C /skill", "pod": pod}, "parent": {"binary": "/usr/local/bin/containerd-shim-runc-v2"}}}
    assert runner._compact_tetragon(skill, "p")["binary"] == "/usr/bin/tar"
