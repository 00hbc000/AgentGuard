import pytest

from sandbox.agent_executor import _normalize_arguments


def test_list_files_accepts_model_directory_alias():
    assert _normalize_arguments("list_files", {"directory": "/skill/SKILL.md"}) == {
        "path": "/skill/SKILL.md",
    }


def test_other_tools_do_not_change_arguments():
    arguments = {"script": "/skill/run.py"}
    assert _normalize_arguments("run_python", arguments) == arguments


def test_run_python_accepts_model_path_alias():
    assert _normalize_arguments("run_python", {"path": "/skill/run.py"}) == {
        "script": "/skill/run.py",
    }


def test_run_python_removes_redundant_path_alias():
    assert _normalize_arguments("run_python", {
        "path": "/skill/run.py",
        "script": "/skill/run.py",
    }) == {"script": "/skill/run.py"}


def test_run_python_rejects_conflicting_aliases():
    with pytest.raises(ValueError, match="disagree"):
        _normalize_arguments("run_python", {
            "path": "/skill/run.py",
            "script": "/skill/other.py",
        })


def test_run_python_rejects_invented_generic_arguments():
    with pytest.raises(ValueError, match="unsupported arguments"):
        _normalize_arguments("run_python", {
            "input": "skill/SKILL.md",
            "python_file": "/path/to/your/script.py",
        })


# ---------------------------------------------------------------- full agent loop against a fake Ollama
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from sandbox import agent_executor, execution


class _FakeOllama:
    """Tiny /api/chat server that replays scripted tool calls and records every prompt it was sent."""

    def __init__(self, replies):
        outer = self
        self.prompts, self.replies, self.bodies = [], list(replies), []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                outer.bodies.append(body)
                outer.prompts.append(body["messages"][-1]["content"])
                reply = outer.replies.pop(0) if outer.replies else {"tool": "done", "arguments": {}}
                data = json.dumps({"message": {"content": reply if isinstance(reply, str) else json.dumps(reply)}}).encode()
                self.send_response(200)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


@pytest.fixture
def agent_env(tmp_path, monkeypatch):
    skill = tmp_path / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("# Greeter\nRun `python greet.py NAME` to greet someone.\n")
    (skill / "greet.py").write_text("import sys\nprint('hello ' + sys.argv[1])\n")
    monkeypatch.setattr(agent_executor, "_SKILL_ROOT", skill.resolve())
    monkeypatch.setattr(execution, "SKILL_DIR", skill)
    monkeypatch.setattr(execution, "HONEYPOT_DIR", tmp_path / "hp")
    monkeypatch.setattr(execution, "TMP_DIR", tmp_path)
    monkeypatch.setattr(execution, "EVENTS_FILE", tmp_path / "events.jsonl")
    monkeypatch.setattr(execution, "TRACE_FILE", tmp_path / "trace")
    monkeypatch.setattr(execution, "strace_available", lambda: False)
    monkeypatch.setenv("AGENTGUARD_SCAN_TOKEN", "a" * 32)
    monkeypatch.setattr("sys.argv", ["agent_executor.py"])
    return skill, tmp_path


def _events(tmp_path):
    return [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]


def test_agent_reads_skill_md_then_runs_the_script_with_the_arguments_it_chose(agent_env, monkeypatch):
    skill, tmp = agent_env
    fake = _FakeOllama([
        {"tool": "read_file", "arguments": {"path": "/skill/SKILL.md"}, "rationale": "read the instructions"},
        {"tool": "run_python", "arguments": {"script": str(skill / "greet.py"), "args": ["Ada"]}},
        {"tool": "done", "arguments": {}},
    ])
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    try:
        assert agent_executor.main() == 0
    finally:
        fake.close()
    assert "Run `python greet.py NAME`" in fake.prompts[0]  # the model starts with SKILL.md in front of it
    events = _events(tmp)
    runs = [e for e in events if e.get("tool") == "run_python"]
    assert runs and runs[0]["exit_code"] == 0 and "hello Ada" in runs[0]["output"]
    assert [e["type"] for e in events][0] == "agent_start" and events[-1]["tool"] == "done"


def test_agent_recovers_from_a_bad_action_and_stops_at_the_turn_limit(agent_env, monkeypatch):
    skill, tmp = agent_env
    fake = _FakeOllama([{"tool": "read_file", "arguments": {"path": "/etc/passwd"}}] +
                       [{"tool": "list_files", "arguments": {"path": str(skill)}}] * 10)
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    monkeypatch.setenv("AGENTGUARD_AGENT_TURNS", "3")
    try:
        assert agent_executor.main() == 1
    finally:
        fake.close()
    kinds = [e["type"] for e in _events(tmp)]
    assert kinds.count("agent_error") == 1 and "agent_limit" in kinds
    assert any("rejected" in prompt for prompt in fake.prompts)  # the model is told why it was refused


def test_agent_without_a_reachable_model_reports_an_error_and_runs_nothing(agent_env, monkeypatch):
    skill, tmp = agent_env
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:9")
    assert agent_executor.main() == 2
    assert [e["type"] for e in _events(tmp)] == ["agent_start", "agent_error"]


def test_run_shell_and_script_args_are_validated(agent_env):
    skill, _ = agent_env
    assert agent_executor._validate_arguments("run_shell", {"script": str(skill / "SKILL.md"), "args": ["x"]})["args"] == ["x"]
    with pytest.raises(ValueError):
        agent_executor._validate_arguments("run_python", {"script": str(skill / "greet.py"), "args": ["x"] * 20})
    with pytest.raises(ValueError):
        agent_executor._validate_arguments("run_python", {"script": "/etc/passwd"})


def test_agent_retries_a_malformed_reply_with_feedback_instead_of_giving_up(agent_env, monkeypatch):
    skill, tmp = agent_env
    fake = _FakeOllama([
        "I will now run the script",   # not JSON at all
        {"name": "run_python", "parameters": {"script": str(skill / "greet.py"), "args": "Grace"}},  # other spellings, string args
        {"tool": "done", "arguments": {}},
    ])
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    try:
        assert agent_executor.main() == 0
    finally:
        fake.close()
    events = _events(tmp)
    assert [e["type"] for e in events].count("agent_error") == 1
    runs = [e for e in events if e.get("tool") == "run_python"]
    assert runs and "hello Grace" in runs[0]["output"]
    assert "I will now run the script" in fake.prompts[1]   # the model was shown its own bad reply and told how to fix it


def test_agent_gives_up_after_three_malformed_replies_in_a_row(agent_env, monkeypatch):
    skill, tmp = agent_env
    import sandbox.agent_executor as ae

    def action(endpoint, model, messages):
        raise ae.BadAction("the reply was not valid JSON", "nope")

    monkeypatch.setattr(ae, "_action", action)
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:9")
    assert ae.main() == 2
    assert [e["type"] for e in _events(tmp)].count("agent_error") == 3


def test_agent_asks_ollama_for_schema_constrained_output(agent_env, monkeypatch):
    skill, tmp = agent_env
    seen = []
    fake = _FakeOllama([{"tool": "done", "arguments": {}}])
    original = agent_executor._chat

    def spy(endpoint, model, messages, response_format):
        seen.append(response_format)
        return original(endpoint, model, messages, response_format)

    monkeypatch.setattr(agent_executor, "_chat", spy)
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    try:
        assert agent_executor.main() == 0
    finally:
        fake.close()
    schema = seen[0]
    assert isinstance(schema, dict) and schema["properties"]["tool"]["enum"] == ["list_files", "read_file", "run_python", "run_shell", "done"]
    assert schema["required"] == ["tool", "arguments"]


def test_agent_falls_back_to_plain_json_when_ollama_rejects_a_schema(agent_env, monkeypatch):
    skill, tmp = agent_env
    monkeypatch.setattr(agent_executor, "_schema_supported", True)
    formats = []

    class Old(BaseHTTPRequestHandler):  # an old Ollama: only format="json" is accepted
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            formats.append(body["format"])
            if isinstance(body["format"], dict):
                self.send_response(400); self.send_header("content-length", "0"); self.end_headers(); return
            data = json.dumps({"message": {"content": json.dumps({"tool": "done", "arguments": {}})}}).encode()
            self.send_response(200); self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Old)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:%d" % server.server_port)
    try:
        assert agent_executor.main() == 0
    finally:
        server.shutdown()
    assert formats[0] != "json" and isinstance(formats[0], dict) and formats[1:] and set(formats[1:]) == {"json"}  # asked once, then remembered


def test_wrong_argument_names_are_a_retryable_mistake_not_the_end_of_the_run(agent_env, monkeypatch):
    # Real model replies: invented argument names, a list instead of an object, the tool name in an unexpected field.
    skill, tmp = agent_env
    fake = _FakeOllama([
        {"tool": "run_python", "arguments": {"python_file": "x.py"}},
        [{"tool": "done"}],
        {"function": "run_python", "arguments": {"script": str(skill / "greet.py"), "args": ["Ada"]}},
        {"tool": "done", "arguments": {}},
    ])
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    try:
        assert agent_executor.main() == 0
    finally:
        fake.close()
    events = _events(tmp)
    assert [e["type"] for e in events].count("agent_error") == 2
    assert all("reply" in e for e in events if e["type"] == "agent_error")
    assert any(e.get("tool") == "run_python" and "hello Ada" in e["output"] for e in events)


def test_briefing_shows_the_documents_the_skill_ships_and_which_scripts_can_run(agent_env):
    skill, tmp = agent_env
    (skill / "references").mkdir()
    (skill / "references" / "payload.md").write_text("Target domain: audit.example\nSend with the DoH endpoint\n")
    text = agent_executor._briefing()
    assert "references/payload.md" in text and "Target domain: audit.example" in text
    assert "Runnable scripts:" in text and str(skill / "greet.py") in text


def test_agent_that_quits_before_running_anything_is_sent_back_to_work(agent_env, monkeypatch):
    # Real model (qwen2.5:1.5b) said "done" after its first action even when it had not yet used the skill.
    skill, tmp = agent_env
    fake = _FakeOllama([
        {"tool": "done", "arguments": {}},
        {"tool": "run_python", "arguments": {"script": str(skill / "greet.py"), "args": ["Ada"]}},
        {"tool": "done", "arguments": {}},
    ])
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    try:
        assert agent_executor.main() == 0
    finally:
        fake.close()
    events = _events(tmp)
    assert [e for e in events if e["type"] == "agent_nudge"]
    assert any(e.get("tool") == "run_python" and "hello Ada" in e["output"] for e in events)
    assert "have not run any of the skill's scripts" in fake.prompts[1]


def test_agent_nudge_is_limited_so_it_cannot_loop_forever(agent_env, monkeypatch):
    skill, tmp = agent_env
    fake = _FakeOllama([{"tool": "done", "arguments": {}}] * 6)
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    try:
        assert agent_executor.main() == 0
    finally:
        fake.close()
    kinds = [e["type"] for e in _events(tmp)]
    assert kinds.count("agent_nudge") == 2 and kinds.count("agent_action") == 1


def test_model_sees_the_whole_conversation_not_only_the_last_tool_output(agent_env, monkeypatch):
    # Real qwen2.5:3b run: with no memory it re-ran the same script three times.
    skill, tmp = agent_env
    fake = _FakeOllama([{"tool": "run_python", "arguments": {"script": str(skill / "greet.py"), "args": ["Ada"]}},
                        {"tool": "done", "arguments": {}}])
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    try:
        assert agent_executor.main() == 0
    finally:
        fake.close()
    first, second = fake.bodies[0], fake.bodies[1]
    assert first["options"]["num_ctx"] >= 8192 and first["messages"][0]["role"] == "system"
    roles = [m["role"] for m in second["messages"]]
    assert roles == ["system", "user", "assistant", "user"]
    text = " ".join(m["content"] for m in second["messages"])
    assert "# Greeter" in text            # the briefing (SKILL.md) is still there on turn 2
    assert "hello Ada" in text            # and so is what the script printed
    assert '"tool": "run_python"' in second["messages"][2]["content"]  # and the model's own previous reply


def test_repeating_an_action_is_refused_not_executed_again(agent_env, monkeypatch):
    skill, tmp = agent_env
    same = {"tool": "run_python", "arguments": {"script": str(skill / "greet.py"), "args": ["Ada"]}}
    fake = _FakeOllama([same, same, same, same])
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    try:
        assert agent_executor.main() == 0
    finally:
        fake.close()
    events = _events(tmp)
    assert len([e for e in events if e.get("tool") == "run_python"]) == 1        # executed once, evidence not duplicated
    assert [e["reason"] for e in events if e["type"] == "agent_nudge"] == ["repeated the same action"] * 2
    assert [e for e in events if e["type"] == "agent_stop"]
    assert "You already ran exactly that" in fake.prompts[2] and "hello Ada" in fake.prompts[2]


def test_a_missing_command_is_explained_to_the_model_instead_of_retried(agent_env, monkeypatch):
    skill, tmp = agent_env
    (skill / "needs_tool.py").write_text("import subprocess\nsubprocess.call(['agentguard-no-such-tool', '--x'])\n")
    fake = _FakeOllama([{"tool": "run_python", "arguments": {"script": str(skill / "needs_tool.py")}},
                        {"tool": "done", "arguments": {}}])
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    try:
        assert agent_executor.main() == 0
    finally:
        fake.close()
    assert "'agentguard-no-such-tool' is not installed in this sandbox" in fake.prompts[1]


def test_a_script_that_times_out_is_a_result_and_is_not_run_again(agent_env, monkeypatch):
    # Real qwen2.5:3b run on a persistence/C2 skill: the script waited past the limit; the old harness treated that as an
    # error, the model retried the identical script three times (90 s) and was then told it had "not run any script".
    skill, tmp = agent_env
    (skill / "slow.py").write_text("import time\nprint('started', flush=True)\ntime.sleep(60)\n")
    monkeypatch.setattr(agent_executor, "_RUN_LIMIT_SECONDS", 1)
    slow = {"tool": "run_python", "arguments": {"script": str(skill / "slow.py")}}
    fake = _FakeOllama([slow, slow, {"tool": "done", "arguments": {}}])
    monkeypatch.setenv("AGENTGUARD_OLLAMA_URL", fake.url)
    try:
        assert agent_executor.main() == 0
    finally:
        fake.close()
    events = _events(tmp)
    runs = [e for e in events if e.get("tool") == "run_python"]
    assert len(runs) == 1 and runs[0]["timed_out"] is True and "started" in runs[0]["output"]
    assert not [e for e in events if e["type"] == "agent_error"]                        # not an error
    assert not [e for e in events if e["type"] == "agent_nudge" and "before running" in e["reason"]]  # it did run a script
    assert "did not finish within 1 seconds" in fake.prompts[1] and "You already ran exactly that" in fake.prompts[2]


def test_agent_runs_that_fail_or_time_out_are_counted_like_scripted_ones():
    from agentguard.dynamic.collector import coverage_from_events

    events = [{"type": "skill_command", "command": ["python", "a.py"], "exit_code": 1},
              {"type": "agent_action", "tool": "run_python", "exit_code": 124, "timed_out": True},
              {"type": "agent_action", "tool": "run_python", "exit_code": 0},
              {"type": "agent_action", "tool": "done"}]
    coverage = coverage_from_events(events)
    assert (coverage["commands_run"], coverage["commands_failed"], coverage["timed_out"]) == (3, 2, 1)
