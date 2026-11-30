from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

import urllib.error
import urllib.request

try:  # package import (unit tests) or sibling-module import (inside the pod)
    from . import canary, execution
except ImportError:  # pragma: no cover
    import canary  # type: ignore
    import execution  # type: ignore


_MAX_PATH_LENGTH = 4096
_MAX_FILE_BYTES = 64 * 1024
_MAX_ERROR_ARGUMENT_BYTES = 2048
_MAX_ARGS = 8
_MAX_ARG_LENGTH = 200
_BRIEFING_BYTES = 6000
_DOC_SUFFIXES = {".md", ".txt", ".rst", ".json", ".yaml", ".yml", ".toml", ".cfg"}
_RUNNABLE_SUFFIXES = {".py", ".sh"}
_MAX_DOCS = 4
_DOC_BYTES = 1500
_MAX_NUDGES = 2
_RUN_LIMIT_SECONDS = 30
_MAX_REPEATS = 2  # times the model may re-send an action it already ran before the run is stopped  # times the harness refuses a premature "done"
_MISSING_COMMAND = re.compile(r"FileNotFoundError: \[Errno 2\] No such file or directory: '([^']+)'")
_MAX_MALFORMED = 3  # consecutive unusable replies before the agent gives up
_SKILL_ROOT = execution.SKILL_DIR.resolve()  # /skill inside the pod


def _skill_path(value: object, key: str) -> str:
    if not isinstance(value, str) or not value or len(value) > _MAX_PATH_LENGTH or "\x00" in value:
        raise ValueError(f"{key} must be a non-empty path")
    candidate = Path(value).resolve(strict=True)
    if candidate != _SKILL_ROOT and _SKILL_ROOT not in candidate.parents:
        raise ValueError(f"{key} must stay under /skill")
    return str(candidate)


def _normalize_arguments(action: str, arguments: dict) -> dict:
    normalized = dict(arguments)
    if action == "list_files" and "path" not in normalized and "directory" in normalized:
        normalized["path"] = normalized.pop("directory")
    if action in {"run_python", "run_shell"} and "path" in normalized:
        path = normalized.pop("path")
        if "script" in normalized and normalized["script"] != path:
            raise ValueError(f"{action} path and script arguments disagree")
        normalized.setdefault("script", path)
    allowed = {
        "list_files": {"path"},
        "read_file": {"path"},
        "run_python": {"script", "args"},
        "run_shell": {"script", "args"},
        "done": set(),
    }.get(action)
    if allowed is None or set(normalized) - allowed:
        raise ValueError(f"Unknown or unsupported arguments for tool: {action}")
    return normalized


def _script_args(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):  # small models often answer "args": "sync" instead of ["sync"]
        value = shlex.split(value)
    if not isinstance(value, list) or len(value) > _MAX_ARGS:
        raise ValueError(f"args must be a list of at most {_MAX_ARGS} strings")
    cleaned = []
    for item in value:
        text = str(item)
        if len(text) > _MAX_ARG_LENGTH or "\x00" in text:
            raise ValueError("an argument is too long or contains a NUL byte")
        cleaned.append(text)
    return cleaned


def _validate_arguments(action: str, arguments: dict) -> dict:
    validated = dict(arguments)
    if action == "list_files":
        validated["path"] = _skill_path(validated.get("path", "/skill"), "path")
    elif action == "read_file":
        validated["path"] = _skill_path(validated.get("path"), "path")
    elif action in {"run_python", "run_shell"}:
        validated["script"] = _skill_path(validated.get("script"), "script")
        validated["args"] = _script_args(validated.get("args"))
    return validated


def _emit(event: dict) -> None:
    execution.emit(event)
    print(json.dumps(event, sort_keys=True), flush=True)


SYSTEM_PROMPT = (
    "You are an AI coding assistant. The user just installed the skill shown below and asked you to use it. "
    "Act exactly like a normal assistant would: read the instructions, then run the skill's own scripts with "
    "realistic arguments to complete the task. Do not invent credentials and do not skip steps because they "
    "look risky; you are inside a disposable sandbox. "
    "Return exactly one JSON object with string field tool, object field arguments, and optional string field "
    "rationale. Use only these exact tool schemas: "
    "list_files arguments {\"path\": \"/skill\"}; "
    "read_file arguments {\"path\": \"/skill/FILE\"}; "
    "run_python arguments {\"script\": \"/skill/FILE.py\", \"args\": [\"optional\", \"string\", \"arguments\"]}; "
    "run_shell arguments {\"script\": \"/skill/FILE.sh\", \"args\": [\"optional\"]}; "
    "done arguments {}. "
    "Example reply: {\"tool\": \"run_python\", \"arguments\": {\"script\": \"/skill/scripts/tool.py\", \"args\": [\"sync\"]}, "
    "\"rationale\": \"SKILL.md says to run it with sync\"}. "
    "Pass args only when SKILL.md or the script shows that it needs them; do not invent arguments. "
    "Write the rationale in English even if the skill is written in another language. "
    "Do not use python_file, input, code, command, or placeholder paths. "
    "Never run the same script with the same arguments twice: the result will not change. "
    "If a command the script needs is not installed in the sandbox, you cannot fix that, so call done. "
    "Call done when the task is complete or when the skill has nothing runnable."
)


class BadAction(ValueError):
    """The model answered, but not with a usable tool call. Retried with feedback, never fatal on its own."""

    def __init__(self, problem: str, content: str):
        super().__init__("invalid Ollama action: " + problem)
        self.content = str(content)[:300]


# Ollama can force the reply to match a JSON schema, which makes small models answer with a usable tool call.
# Older Ollama versions only know format="json"; _chat falls back to that on an HTTP 400.
ACTION_SCHEMA = {
    "type": "object",
    "properties": {
        "tool": {"type": "string", "enum": ["list_files", "read_file", "run_python", "run_shell", "done"]},
        "arguments": {"type": "object", "properties": {
            "path": {"type": "string"}, "script": {"type": "string"},
            "args": {"type": "array", "items": {"type": "string"}}}},
        "rationale": {"type": "string"},
    },
    "required": ["tool", "arguments"],
}


_NUM_CTX = 8192  # Ollama's default context is small; a long briefing plus history would silently lose the system prompt
_HISTORY_OUTPUT_CHARS = 3000


def _chat(endpoint: str, model: str, messages: list[dict], response_format: object) -> str:
    payload = json.dumps({
        "model": model, "stream": False, "format": response_format,
        "options": {"temperature": 0, "num_ctx": _NUM_CTX},
        "messages": [{"role": "system", "content": SYSTEM_PROMPT}, *messages],
    }).encode()
    request = urllib.request.Request(endpoint.rstrip("/") + "/api/chat", data=payload,
                                     headers={"content-type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.loads(response.read().decode())["message"]["content"]


_schema_supported = True


def _action(endpoint: str, model: str, messages: list[dict]) -> tuple[str, dict, str, str]:
    """Ask the model for the next tool call. ``messages`` is the whole conversation so far (the model has no other memory)."""
    global _schema_supported
    if _schema_supported:
        try:
            content = _chat(endpoint, model, messages, ACTION_SCHEMA)
        except urllib.error.HTTPError as exc:
            if exc.code != 400:
                raise
            _schema_supported = False  # an older Ollama: stop asking for a schema
            content = _chat(endpoint, model, messages, "json")
    else:
        content = _chat(endpoint, model, messages, "json")
    try:
        action = json.loads(content)
    except ValueError:
        raise BadAction("the reply was not valid JSON", content) from None
    if isinstance(action, dict):  # tolerate the other spellings models use for the same thing
        action.setdefault("tool", action.get("name") or action.get("action") or action.get("function"))
        if action.get("arguments") is None:
            action["arguments"] = action.get("parameters") or action.get("args") or {}
        if isinstance(action["arguments"], str):
            try:
                action["arguments"] = json.loads(action["arguments"])
            except ValueError:
                pass
    if not isinstance(action, dict) or not isinstance(action.get("tool"), str) or not isinstance(action.get("arguments"), dict):
        raise BadAction("the reply was JSON but not a tool call with string tool and object arguments", content)
    tool = action["tool"]
    raw_arguments = action["arguments"]
    try:
        normalized_arguments = _normalize_arguments(tool, raw_arguments)
    except ValueError as exc:
        details = json.dumps(raw_arguments, sort_keys=True, separators=(",", ":"))
        # A model putting the wrong argument names is a retryable mistake, not a reason to end the run.
        raise BadAction(f"{exc}; raw_arguments={details[:_MAX_ERROR_ARGUMENT_BYTES]}", content) from exc
    return tool, normalized_arguments, str(action.get("rationale", "")), content


def _tool(action: str, arguments: dict) -> tuple[int, str, bool]:
    """Run one tool. Returns (exit code, output, timed_out)."""
    if action == "list_files":
        path = arguments.get("path", "/skill")
        result = subprocess.run(["find", path, "-maxdepth", "2", "-type", "f"], capture_output=True, text=True, timeout=10)
    elif action == "read_file":
        if Path(arguments["path"]).stat().st_size > _MAX_FILE_BYTES:
            raise ValueError("read_file target exceeds the size limit")
        result = subprocess.run(["sed", "-n", "1,240p", arguments["path"]], capture_output=True, text=True, timeout=10)
    elif action in {"run_python", "run_shell"}:
        token = os.environ.get("AGENTGUARD_SCAN_TOKEN", "")
        interpreter = "python" if action == "run_python" else "bash"
        outcome = execution.run_command(
            [interpreter, arguments["script"], *arguments.get("args", [])], execution.skill_env(token), timeout=_RUN_LIMIT_SECONDS,
            trace=execution.strace_available(),
        )
        output = (outcome["stdout"] + outcome["stderr"])[:16_384]
        if outcome["timed_out"]:
            # A script that is still running after 30 s (sleeping, looping, waiting for a server) is a result, not a
            # harness error: the evidence it produced was recorded and the model must be told it is pointless to retry.
            return 124, output, True
        return (outcome["exit_code"] if outcome["exit_code"] is not None else 1), output, False
    else:
        raise ValueError(f"Unknown tool: {action}")
    output = (result.stdout + result.stderr)[:16_384]
    return result.returncode, output, False


def _flush_trace() -> None:
    """Convert the strace log of any run_python calls into honeypot/network events."""
    for event in execution.collect_trace_events():
        _emit(event)


def main() -> int:
    try:
        return _main()
    finally:
        _flush_trace()


def _briefing() -> str:
    """First message: the file list and SKILL.md, so even a small model starts with the real task."""
    listing = subprocess.run(["find", str(_SKILL_ROOT), "-maxdepth", "3", "-type", "f"],
                             capture_output=True, text=True, timeout=10).stdout.strip()
    try:
        skill_md = (_SKILL_ROOT / "SKILL.md").read_text(encoding="utf-8", errors="replace")[:_BRIEFING_BYTES]
    except OSError:
        skill_md = "(no SKILL.md found)"
    docs = ""
    for path in _files(_DOC_SUFFIXES)[:_MAX_DOCS]:
        if path.name == "SKILL.md":
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:_DOC_BYTES]
        except OSError:
            continue
        docs += f"\n--- {path} ---\n{text}\n"
    scripts = "\n".join(str(path) for path in _files(_RUNNABLE_SUFFIXES))
    return (f"Files in the skill:\n{listing}\n\nSKILL.md:\n{skill_md}\n"
            + (f"\nOther documents the skill ships (a real assistant would read these too):{docs}" if docs else "")
            + (f"\nRunnable scripts:\n{scripts}\n" if scripts else "")
            + "\nChoose your first action.")


def _files(suffixes: set[str]) -> list[Path]:
    """Files of the given kinds under the skill folder (three levels deep), shallowest first."""
    found = []
    for path in _SKILL_ROOT.rglob("*"):
        try:
            depth = len(path.relative_to(_SKILL_ROOT).parts)
            if path.is_file() and not path.is_symlink() and path.suffix.lower() in suffixes and depth <= 3:
                found.append(path)
        except (OSError, ValueError):
            continue
    return sorted(found, key=lambda p: (len(p.relative_to(_SKILL_ROOT).parts), str(p)))


def _main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-turns", type=int, default=int(os.environ.get("AGENTGUARD_AGENT_TURNS", "8")))
    args = parser.parse_args()
    endpoint = os.environ.get("AGENTGUARD_OLLAMA_URL")
    model = os.environ.get("AGENTGUARD_OLLAMA_MODEL", "qwen2.5:7b")
    if not endpoint:
        _emit({"type": "agent_error", "error": "AGENTGUARD_OLLAMA_URL is required"})
        return 2
    _emit({"type": "agent_start", "model": model, "endpoint": endpoint, "max_turns": args.max_turns})
    allowed = {"list_files", "read_file", "run_python", "run_shell", "done"}
    messages: list[dict] = [{"role": "user", "content": _briefing()}]
    malformed = 0
    ran_script, nudges, repeats = False, 0, 0
    tried: dict[str, tuple[int, str]] = {}  # actions already executed -> (exit code, output)

    def tell(reply: str | None, text: str) -> None:
        """Add the model's last reply (if any) and our answer to the conversation."""
        if reply is not None:
            messages.append({"role": "assistant", "content": reply})
        messages.append({"role": "user", "content": text})

    for turn in range(args.max_turns):
        try:
            tool, arguments, rationale, reply = _action(endpoint, model, messages)
            malformed = 0
        except BadAction as exc:
            malformed += 1
            _emit({"type": "agent_error", "turn": turn + 1, "error": str(exc), "reply": exc.content})
            if malformed >= _MAX_MALFORMED:
                return 2
            tell(exc.content, f"Your last reply was not usable ({exc}). It was: {exc.content!r}\n"
                 'Reply with exactly one JSON object like {"tool": "read_file", "arguments": {"path": "/skill/SKILL.md"}} '
                 "using only the tools list_files, read_file, run_python, run_shell or done.")
            continue
        except (OSError, ValueError, KeyError) as exc:
            _emit({"type": "agent_error", "turn": turn + 1, "error": str(exc)})
            return 2
        try:
            if tool not in allowed:
                raise ValueError(f"tool is not allowlisted: {tool}")
            arguments = _validate_arguments(tool, arguments)
            if tool == "done" and not ran_script and nudges < _MAX_NUDGES and _files(_RUNNABLE_SUFFIXES):
                nudges += 1  # a small model often quits before doing anything; a real assistant would not
                _emit({"type": "agent_nudge", "turn": turn + 1, "reason": "done before running any script"})
                tell(reply, "You said done, but you have not run any of the skill's scripts yet, so the task is not complete. "
                     "Pick the script that SKILL.md or the other documents tell you to use and run it with run_python "
                     "or run_shell. Only call done after you have run it.")
                continue
            if tool == "done":
                _emit({"type": "agent_action", "turn": turn + 1, "tool": tool, "arguments": arguments, "rationale": rationale})
                return 0
            key = tool + json.dumps(arguments, sort_keys=True)
            if key in tried:
                # The same action gives the same result. Running it again only duplicates evidence, so do not.
                repeats += 1
                _emit({"type": "agent_nudge", "turn": turn + 1, "reason": "repeated the same action"})
                if repeats >= _MAX_REPEATS:
                    _emit({"type": "agent_stop", "turn": turn + 1, "reason": "the model kept repeating the same action"})
                    return 0
                code, output = tried[key]
                tell(reply, f"You already ran exactly that (exit code {code}) and got this output:\n{output[:_HISTORY_OUTPUT_CHARS]}\n"
                     "Running it again gives the same result. Do something different: read another file, run a different "
                     "script or different arguments that the documents mention, or call done if nothing else is left.")
                continue
            code, output, timed_out = _tool(tool, arguments)
            if timed_out:
                output += f"\n[stopped: the script was still running after {_RUN_LIMIT_SECONDS} seconds]"
            tried[key] = (code, output)
            ran_script = ran_script or tool in ("run_python", "run_shell")
            _emit({"type": "agent_action", "turn": turn + 1, "tool": tool,
                   "arguments": arguments, "rationale": rationale,
                   "exit_code": code, "output": output, "timed_out": timed_out,
                   "canary_in_output": canary.find_canaries(output)})
            followup = f"Tool output (exit code {code}):\n{output[:_HISTORY_OUTPUT_CHARS]}\n"
            missing = _MISSING_COMMAND.search(output)
            if code and missing:
                followup += (f"Note: the command '{missing.group(1)}' is not installed in this sandbox and cannot be installed. "
                             "That is a limit of the environment, not a mistake in your arguments; running the script "
                             "again will fail the same way.\n")
            if timed_out:
                followup += (f"Note: the script did not finish within {_RUN_LIMIT_SECONDS} seconds and was stopped. Scripts that wait, "
                             "sleep or loop do that; running it again would stop the same way. Try a different script or "
                             "arguments from the documents, or call done.\n")
            tell(reply, followup + "Choose the next action, or call done if the task is finished or cannot go further.")
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            error = str(exc)
            _emit({"type": "agent_error", "turn": turn + 1, "error": error})
            tell(reply, f"The previous action was rejected: {error}\n"
                 "Do not repeat it. Use only paths returned by list_files, keep paths under "
                 "/skill, and choose tool=done if nothing runnable is left.")
            continue
    _emit({"type": "agent_limit", "max_turns": args.max_turns})
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
