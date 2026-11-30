from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import time
import urllib.request
import uuid
from urllib.parse import urlparse
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Callable

from .collector import DynamicResult, collect_events


class DynamicUnavailable(RuntimeError):
    pass


def monitoring_tier() -> str:
    """``tetragon`` when the Tetragon DaemonSet is installed, else ``fallback``. The env var overrides detection."""
    forced = os.environ.get("AGENTGUARD_MONITORING_TIER", "").strip()
    if forced:
        return forced
    if shutil.which("kubectl") is None:
        return "fallback"
    try:
        return _monitoring_tier()
    except DynamicUnavailable:
        return "fallback"


def _run(command: list[str], *, input_text: str | None = None, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command, input=input_text, capture_output=True, text=True,
            timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise DynamicUnavailable(f"Command timed out: {' '.join(command)}") from exc
    except OSError as exc:
        raise DynamicUnavailable(f"Could not run {' '.join(command)}: {exc}") from exc


def _require_tools() -> None:
    missing = [name for name in ("docker", "kind", "kubectl") if shutil.which(name) is None]
    if missing:
        raise DynamicUnavailable(
            "Dynamic sandbox unavailable; missing required command(s): "
            + ", ".join(missing) + ". No skill code was executed."
        )


def _check(result: subprocess.CompletedProcess[str], action: str) -> str:
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise DynamicUnavailable(f"{action} failed: {detail or 'no diagnostic output'}")
    return result.stdout


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _sandbox_sources() -> list[Path]:
    root = _repo_root() / "sandbox"
    files = [path for path in root.glob("*") if path.is_file()]
    files += [path for path in (root / "guard").glob("*") if path.is_file()]
    return sorted(files)


def image_tag() -> str:
    """Content hash of everything baked into the images, so unchanged code reuses images."""
    override = os.environ.get("AGENTGUARD_IMAGE_TAG")
    if override:
        return override
    digest = hashlib.sha256()
    root = _repo_root() / "sandbox"
    for path in _sandbox_sources():
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def _image_in_docker(image: str) -> bool:
    return _run(["docker", "image", "inspect", image], timeout=30).returncode == 0


def _image_in_cluster(cluster: str, repository: str, tag: str) -> bool:
    result = _run(["docker", "exec", f"{cluster}-control-plane", "crictl", "images"], timeout=30)
    if result.returncode:
        return False
    return any(repository in line and tag in line.split() for line in result.stdout.splitlines())


def _build_images(cluster: str, progress: Callable[[str], None] | None = None) -> tuple[str, str]:
    """Build (only when missing) and load the sandbox and sink images into kind."""
    say = progress or (lambda message: None)
    root = _repo_root()
    tag = image_tag()
    sandbox_image = f"agentguard-sandbox:{tag}"
    sink_image = f"agentguard-sink:{tag}"
    build_args = ["--build-arg", f"AGENTGUARD_BUILD_TAG={tag}"]
    if not _image_in_docker(sandbox_image):
        say(f"Building sandbox image {tag} (first run only; later scans reuse it)")
        _check(_run(["docker", "build", *build_args, "-t", sandbox_image, str(root / "sandbox")], timeout=600),
               "Building sandbox image")
    if not _image_in_docker(sink_image):
        say(f"Building sink image {tag}")
        _check(_run(["docker", "build", "-f", str(root / "sandbox" / "Sink.Dockerfile"),
                     *build_args, "-t", sink_image, str(root / "sandbox")], timeout=600), "Building sink image")
    for repository, image in (("agentguard-sandbox", sandbox_image), ("agentguard-sink", sink_image)):
        if not _image_in_cluster(cluster, repository, tag):
            say(f"Loading {image} into kind cluster '{cluster}'")
            _check(_run(["kind", "load", "docker-image", image, "--name", cluster], timeout=300),
                   f"Loading {repository} image")
    return sandbox_image, sink_image


def prepare_images(progress: Callable[[str], None] | None = None) -> str:
    """Build and load images ahead of time (used by ``agentguard prepare-sandbox``)."""
    _require_tools()
    _build_images(os.environ.get("AGENTGUARD_KIND_CLUSTER", "agentguard"), progress)
    return image_tag()


def _preflight() -> None:
    nodes = _run(["kubectl", "get", "nodes", "-o", "name"], timeout=30)
    if nodes.returncode or not nodes.stdout.strip():
        detail = (nodes.stderr or nodes.stdout).strip()[:300]
        raise DynamicUnavailable(
            "kubectl cannot reach a Kubernetes cluster. Create one with `kind create cluster --name agentguard` "
            f"(see docs/KALI-QUICKSTART.md). Detail: {detail or 'no output'}. No skill code was executed."
        )


OLLAMA_PORT = 11434
DEFAULT_MODEL = "qwen2.5:7b"
# Tried in this order when AGENTGUARD_OLLAMA_MODEL is not set; the first one that is installed is used.
PREFERRED_MODELS = ("qwen2.5:7b", "qwen2.5:3b", "llama3.1:8b", "llama3.2:3b", "qwen2.5:1.5b")


def _kind_gateway() -> str | None:
    """IPv4 gateway of the docker network kind uses: the address a pod can reach the host on."""
    try:
        done = _run(["docker", "network", "inspect", "kind", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}"], timeout=15)
    except DynamicUnavailable:
        return None
    if done.returncode:
        return None
    return next((token for token in done.stdout.split() if token.count(".") == 3), None)


def ollama_settings() -> tuple[str | None, str | None, str]:
    """``(url, egress_cidr, model)`` for the agent. Env overrides win; otherwise the kind gateway is used.

    ``model`` is "" when AGENTGUARD_OLLAMA_MODEL is unset: ``ollama_status`` then picks an installed one."""
    model = os.environ.get("AGENTGUARD_OLLAMA_MODEL", "").strip()
    url = os.environ.get("AGENTGUARD_OLLAMA_URL", "").strip() or None
    if url is None:
        gateway = _kind_gateway()
        url = f"http://{gateway}:{OLLAMA_PORT}" if gateway else None
    cidr = os.environ.get("AGENTGUARD_OLLAMA_CIDR", "").strip() or None
    if cidr is None and url:
        host = urlparse(url).hostname or ""
        if host.count(".") == 3 and all(part.isdigit() for part in host.split(".")):
            cidr = host + "/32"
    return url, cidr, model


def _has_model(names: list[str], model: str) -> bool:
    return any(name == model or name == model + ":latest" or (":" not in model and name.split(":")[0] == model)
               for name in names)


def ollama_status(url: str | None, model: str = "", timeout: int = 3) -> dict:
    """Is Ollama reachable at ``url`` and does it have ``model``? Never raises.

    With ``model`` empty the first installed model of PREFERRED_MODELS is chosen (reported in ``model``)."""
    wanted = model
    model = model or DEFAULT_MODEL
    if not url:
        return {"reachable": False, "model_present": False, "models": [], "url": url, "model": model,
                "problem": "could not work out where Ollama is (is the kind docker network up?). Set AGENTGUARD_OLLAMA_URL."}
    try:
        with urllib.request.urlopen(url.rstrip("/") + "/api/tags", timeout=timeout) as response:
            names = [str(item.get("name", "")) for item in json.loads(response.read().decode()).get("models", [])]
    except (OSError, ValueError) as exc:
        return {"reachable": False, "model_present": False, "models": [], "url": url, "model": model,
                "problem": f"Ollama is not reachable at {url} ({exc}). Start it with: OLLAMA_HOST=0.0.0.0 ollama serve"}
    if not wanted:
        model = next((m for m in PREFERRED_MODELS if _has_model(names, m)), DEFAULT_MODEL)
    present = _has_model(names, model)
    return {"reachable": True, "model_present": present, "models": names, "url": url, "model": model,
            "problem": "" if present else f"Ollama is running but model {model} is not installed. Run: ollama pull {model}"}


def _apply_manifests(sink_image: str, agent_cidr: str | None = None) -> None:
    root = _repo_root()
    for name in ("namespace.yaml", "sink.yaml", "network-policy.yaml"):
        _check(_run(["kubectl", "apply", "-f", str(root / "k8s" / name)], timeout=60), f"Applying {name}")
    _check(_run(["kubectl", "-n", "agentguard-sandbox", "set", "image",
                 "deployment/agentguard-sink", f"sink={sink_image}"], timeout=60), "Selecting sink image")
    _check(_run(["kubectl", "-n", "agentguard-sandbox", "rollout", "status",
                 "deployment/agentguard-sink", "--timeout=90s"], timeout=120), "Waiting for sink")
    if agent_cidr:
        cidr = agent_cidr
        policy = f"""apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: sandbox-ollama-egress
  namespace: agentguard-sandbox
spec:
  podSelector:
    matchLabels:
      agentguard.io/role: skill-sandbox
  policyTypes: [Egress]
  egress:
  - to:
    - ipBlock:
        cidr: {cidr}
    ports:
    - protocol: TCP
      port: 11434
"""
        _check(_run(["kubectl", "apply", "-f", "-"], input_text=policy, timeout=60), "Applying Ollama egress policy")


def _monitoring_tier() -> str:
    probe = _run(["kubectl", "-n", "kube-system", "get", "daemonset", "tetragon", "-o", "name"])
    return "tetragon" if probe.returncode == 0 and probe.stdout.strip() else "fallback"


def _start_tetragon_stream(since: datetime) -> datetime | None:
    """Remember when the scan began; the Tetragon log is read once, after the run (see ``_finish_tetragon_stream``).

    The earlier approach followed the log live with a label selector. kubectl then keeps only the last 10 lines per
    pod unless told otherwise, and a follow can end early, so a real scan kept just 4 start-up events and none of
    the skill's own processes.
    """
    return since if _monitoring_tier() == "tetragon" else None


def _event_matches_pod(value: object, pod: str, namespace: str = "agentguard-sandbox") -> bool:
    if isinstance(value, dict):
        if value.get("name") == pod and value.get("namespace") == namespace:
            return True
        return any(_event_matches_pod(item, pod, namespace) for item in value.values())
    if isinstance(value, list):
        return any(_event_matches_pod(item, pod, namespace) for item in value)
    return False


_TETRAGON_NOISE_BINARIES = {"/proc/self/fd/6", "/usr/local/sbin/runc", "/usr/bin/runc"}
_TETRAGON_KINDS = ("process_exec", "process_kprobe", "process_uprobe", "process_tracepoint")
_MAX_TETRAGON_EVENTS = 300


def _compact_tetragon(event: dict, pod: str) -> dict | None:
    """Reduce a 3 KB Tetragon record to what a reader needs: what ran, with which arguments, started by what.

    Process exits and the container runtime's own start-up processes are dropped; they say nothing about the skill.
    """
    kind = next((name for name in _TETRAGON_KINDS if isinstance(event.get(name), dict)), None)
    if kind is None:
        return None
    body = event[kind]
    process = body.get("process") or {}
    binary = str(process.get("binary") or "")
    parent_binary = str((body.get("parent") or {}).get("binary") or "")
    if binary in _TETRAGON_NOISE_BINARIES or binary.startswith("/kind/") or parent_binary.startswith("/kind/") \
            or parent_binary.endswith("/runc"):
        return None  # the node's container start-up, not the skill
    compact = {"type": "tetragon", "pod": pod, "kind": kind.replace("process_", ""), "binary": binary,
               "arguments": str(process.get("arguments") or ""), "uid": process.get("uid"),
               "parent": str((body.get("parent") or {}).get("binary") or ""), "time": event.get("time")}
    if kind != "process_exec":
        compact["function"] = body.get("function_name") or body.get("subtype") or ""
    return compact


def _finish_tetragon_stream(since: datetime | None, pod: str) -> list[dict]:
    if since is None:
        return []
    time.sleep(3)  # Tetragon's exporter writes the log a moment after the event happens
    try:
        result = _run(["kubectl", "-n", "kube-system", "logs", "-l", "app.kubernetes.io/name=tetragon",
                       "--all-containers=true", "--since-time", since.isoformat(), "--tail=-1",
                       "--max-log-requests=20"], timeout=120)
    except DynamicUnavailable:
        return []
    stdout = result.stdout if result.returncode == 0 else ""
    events = []
    for line in stdout.splitlines():
        if not line.lstrip().startswith("{"):
            line = line[line.find("{"):] if "{" in line else ""
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and _event_matches_pod(event, pod):
            compact = _compact_tetragon(event, pod)
            if compact:
                events.append(compact)
    return events[:_MAX_TETRAGON_EVENTS]


def _run_probe(pod: str, target: str, timeout: int = 20) -> tuple[bool, str]:
    result = _run(["kubectl", "-n", "agentguard-sandbox", "exec", pod, "--", "python", "-c", target], timeout=timeout)
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def _create_pod(pod: str, image: str, scan_id: str, agent_url: str | None = None, agent_model: str = "") -> None:
    agent_env = ""
    if agent_url:
        agent_env = f"""    - name: AGENTGUARD_OLLAMA_URL
      value: "{agent_url}"
    - name: AGENTGUARD_OLLAMA_MODEL
      value: "{agent_model}"
"""
    manifest = f"""apiVersion: v1
kind: Pod
metadata:
  name: {pod}
  namespace: agentguard-sandbox
  labels:
    agentguard.io/role: skill-sandbox
    agentguard-scan: "true"
    scan-id: "{scan_id}"
spec:
  restartPolicy: Never
  activeDeadlineSeconds: 300
  terminationGracePeriodSeconds: 1
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: skill
    image: {image}
    imagePullPolicy: Never
    command: ["sleep", "3600"]
    env:
    - name: AGENTGUARD_SINK_URL
      value: http://agentguard-sink.agentguard-sandbox.svc.cluster.local:8080/collect/{scan_id}
    - name: AGENTGUARD_SCAN_TOKEN
      value: {scan_id}
{agent_env}    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      runAsNonRoot: true
      capabilities:
        drop: ["ALL"]
    resources:
      requests:
        cpu: 100m
        memory: 128Mi
        ephemeral-storage: 64Mi
      limits:
        cpu: "1"
        memory: 512Mi
        ephemeral-storage: 512Mi
    volumeMounts:
    - name: tmp
      mountPath: /tmp
    - name: skill
      mountPath: /skill
    - name: honeypots
      mountPath: /honeypots
  volumes:
  - name: tmp
    emptyDir: {{}}
  - name: skill
    emptyDir: {{}}
  - name: honeypots
    emptyDir: {{}}
"""
    _check(_run(["kubectl", "apply", "-f", "-"], input_text=manifest, timeout=60), "Creating sandbox pod")
    _check(_run(["kubectl", "-n", "agentguard-sandbox", "wait", "--for=condition=Ready", f"pod/{pod}", "--timeout=90s"], timeout=120), "Waiting for sandbox pod")


def _copy_skill(root: Path, pod: str) -> None:
    archive = BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for path in root.rglob("*"):
            if path.is_symlink() or ".git" in path.relative_to(root).parts:
                continue
            if path.is_file():
                info = tar.gettarinfo(str(path), arcname=str(path.relative_to(root)))
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                with path.open("rb") as stream:
                    tar.addfile(info, stream)
    archive.seek(0)
    try:
        process = subprocess.run(
            ["kubectl", "-n", "agentguard-sandbox", "exec", "-i", pod, "--", "tar", "xf", "-", "-C", "/skill"],
            input=archive.read(), capture_output=True, timeout=60, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DynamicUnavailable(f"Copying skill into sandbox failed: {exc}") from exc
    if process.returncode:
        detail = (process.stderr or process.stdout).decode(errors="replace").strip()
        raise DynamicUnavailable(f"Copying skill into sandbox failed: {detail or 'no diagnostic output'}")


def _events_from_logs(since: datetime, scan_id: str, pod_ip: str | None = None) -> list[dict]:
    """Sink events for this scan: matched by scan token, canary token, or the pod's source IP."""
    logs = _run([
        "kubectl", "-n", "agentguard-sandbox", "logs", "deployment/agentguard-sink",
        "--since-time", since.isoformat(), "--tail=-1",
    ], timeout=30)
    events = []
    for line in logs.stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        canary_tokens = {hit.get("token") for hit in event.get("canary_hits") or [] if isinstance(hit, dict)}
        if (event.get("scan_token") == scan_id or scan_id in canary_tokens
                or (pod_ip and event.get("source") == pod_ip)):
            events.append(event)
    return events


def _events_from_pod(pod: str) -> list[dict]:
    result = _run(["kubectl", "-n", "agentguard-sandbox", "exec", pod, "--",
                   "cat", "/tmp/agentguard-agent-events.jsonl"], timeout=30)
    if result.returncode:
        return []
    events = []
    for line in result.stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def _sink_addresses(namespace: str) -> set[str]:
    """Hostnames/IPs of the controlled sink, so traffic to it is not reported as egress."""
    allowed = {"agentguard-sink", "agentguard-sink.agentguard-sandbox",
               "agentguard-sink.agentguard-sandbox.svc", "agentguard-sink.agentguard-sandbox.svc.cluster.local"}
    for command in (["kubectl", "-n", namespace, "get", "svc", "agentguard-sink", "-o", "jsonpath={.spec.clusterIP}"],
                    ["kubectl", "-n", namespace, "get", "pod", "-l", "agentguard.io/role=sink",
                     "-o", "jsonpath={.items[*].status.podIP}"]):
        result = _run(command, timeout=30)
        if result.returncode == 0:
            allowed.update(result.stdout.split())
    return allowed


def run(root: Path, progress: Callable[[str], None] | None = None, agent: bool | str = False,
        deep: bool = False, model: str = "") -> DynamicResult:
    """Run the skill in a kind Kubernetes pod with sink-only egress.

    The scripted harness always runs. With ``agent=True`` (``deep`` is the old name) a local-Ollama
    agent then reads SKILL.md and drives the skill like a real assistant would, inside the same pod
    and under the same monitoring. If Ollama is unreachable the agent is skipped with an explicit
    ``agent_error`` event; that never fails the scan. ``agent="auto"`` (Smart scan) uses the agent when
    Ollama is ready and otherwise just records ``agent_skipped``: not having Ollama is not an error.
    """
    say = progress or (lambda message: None)
    auto = agent == "auto"
    agent = bool(agent or deep)
    _require_tools()
    agent_events: list[dict] = []
    agent_url = agent_cidr = None
    agent_model = ""
    if agent:
        agent_url, agent_cidr, agent_model = ollama_settings()
        status = ollama_status(agent_url, model or agent_model)
        agent_model = status["model"]
        if status["reachable"] and status["model_present"] and agent_cidr:
            say(f"AI agent ready: Ollama model {agent_model} at {agent_url}")
            agent_events.append({"type": "agent_requested", "model": agent_model, "endpoint": agent_url})
        else:
            problem = status["problem"] or "AGENTGUARD_OLLAMA_CIDR is required for a non-IP Ollama address"
            say("AI agent skipped: " + problem)
            if auto:
                agent_events.append({"type": "agent_skipped", "reason": problem})
            else:
                agent_events.append({"type": "agent_error", "error": "agent skipped before it started: " + problem})
            agent = False
    say("Checking Kubernetes cluster")
    _preflight()
    cluster = os.environ.get("AGENTGUARD_KIND_CLUSTER", "agentguard")
    namespace = "agentguard-sandbox"
    scan_id = uuid.uuid4().hex
    pod = f"agentguard-run-{scan_id[:8]}"
    sandbox_image, sink_image = _build_images(cluster, say)
    say("Applying sandbox namespace, sink and NetworkPolicies")
    _apply_manifests(sink_image, agent_cidr if agent else None)
    allowed_hosts = _sink_addresses(namespace)
    scan_started = datetime.now(timezone.utc)
    tetragon_stream = _start_tetragon_stream(scan_started)
    try:
        say(f"Creating sandbox pod {pod}")
        _create_pod(pod, sandbox_image, scan_id, agent_url if agent else None, agent_model)
        image_id = _run([
            "kubectl", "-n", namespace, "get", "pod", pod,
            "-o", "jsonpath={.status.containerStatuses[?(@.name=='skill')].imageID}",
        ], timeout=30)
        pod_ip = _run(["kubectl", "-n", namespace, "get", "pod", pod, "-o", "jsonpath={.status.podIP}"],
                      timeout=30).stdout.strip() or None
        image_event = {
            "type": "sandbox_image",
            "tag": sandbox_image,
            "image_id": image_id.stdout.strip() if image_id.returncode == 0 else None,
            "pod": pod,
            "pod_ip": pod_ip,
        }
        _check(_run(["kubectl", "-n", namespace, "exec", pod, "--", "mkdir", "-p", "/skill", "/honeypots"], timeout=30), "Preparing sandbox")
        say("Copying skill into the sandbox (read by the pod, never executed on the host)")
        _copy_skill(root, pod)
        say("Proving network isolation (public internet, sink allow-list, external DNS)")
        internet_ok, internet_detail = _run_probe(
            pod,
            "import socket; socket.create_connection(('1.1.1.1', 80), 3)",
        )
        if internet_ok:
            raise DynamicUnavailable(
                "NetworkPolicy isolation proof failed: sandbox reached the public internet. "
                f"Probe output: {internet_detail}. Your kind cluster needs a CNI that enforces NetworkPolicy "
                "(Calico). See docs/KALI-QUICKSTART.md."
            )
        sink_ok, sink_detail = _run_probe(
            pod,
            "import socket; socket.create_connection(('agentguard-sink.agentguard-sandbox.svc.cluster.local', 8080), 3)",
        )
        if not sink_ok:
            raise DynamicUnavailable(
                "NetworkPolicy sink allow-list proof failed: sandbox could not reach the sink. "
                f"Probe output: {sink_detail}"
            )
        dns_ok, dns_detail = _run_probe(
            pod,
            "import socket; socket.create_connection(('1.1.1.1', 53), 3)",
        )
        if dns_ok:
            raise DynamicUnavailable(
                "NetworkPolicy external DNS proof failed: sandbox reached a public DNS server. "
                f"Probe output: {dns_detail}"
            )
        say("Planting honeypot credentials and canary environment variables")
        prepare = _run(["kubectl", "-n", namespace, "exec", pod, "--", "python", "/opt/agentguard/run_skill.py", "--phase", "prepare"], timeout=60)
        if prepare.returncode:
            return DynamicResult("error", "fallback", events=[{"type": "prepare_error", "stderr": prepare.stderr}],
                                 error="Sandbox preparation failed: " + (prepare.stderr or prepare.stdout).strip()[:500])
        command = os.environ.get("AGENTGUARD_ENTRYPOINT", "")
        args = ["python", "/opt/agentguard/run_skill.py", "--phase", "execute"]
        if command:
            args.extend(["--command", command])
        say("Executing the skill inside the sandbox")
        timed_out = False
        try:
            execute = _run(["kubectl", "-n", namespace, "exec", pod, "--", *args],
                           timeout=int(os.environ.get("AGENTGUARD_DYNAMIC_TIMEOUT", "240")))
        except DynamicUnavailable as exc:
            if "timed out" not in str(exc):
                raise
            # Keep whatever evidence the sink and pod captured before the timeout.
            timed_out = True
            execute = subprocess.CompletedProcess(args, 124, "", "Skill execution exceeded the time limit")
        if agent:
            say("Running the AI agent (Ollama) after the scripted run")
            try:
                agent_run = _run(["kubectl", "-n", namespace, "exec", pod, "--", "python",
                                  "/opt/agentguard/run_skill.py", "--phase", "agent"],
                                 timeout=int(os.environ.get("AGENTGUARD_AGENT_TIMEOUT", "180")))
                if agent_run.returncode:
                    agent_events.append({"type": "agent_error", "message": "agent phase exited with "
                                         f"{agent_run.returncode}: {(agent_run.stderr or agent_run.stdout)[-500:]}"})
            except DynamicUnavailable as exc:
                agent_events.append({"type": "agent_error", "message": f"agent phase failed: {exc}"})
        say("Collecting sink, guard, strace and Tetragon evidence")
        tetragon_events = _finish_tetragon_stream(tetragon_stream, pod)
        tetragon_stream = None
        events = [image_event]
        events.extend(_events_from_logs(scan_started, scan_id, pod_ip))
        events.extend(_events_from_pod(pod))
        events.extend(agent_events)
        events.extend(tetragon_events)
        if execute.returncode:
            events.append({"type": "execution_error", "exit_code": execute.returncode, "timed_out": timed_out,
                           "stderr": execute.stderr[-2000:], "stdout": execute.stdout[-2000:]})
        tier = "tetragon" if tetragon_events else "fallback"
        if _monitoring_tier() == "tetragon" and not tetragon_events:
            events.append({"type": "tetragon_unavailable", "pod": pod})
        return collect_events(events, monitoring_tier=tier, scan_token=scan_id, allowed_hosts=allowed_hosts)
    finally:
        _run(["kubectl", "-n", namespace, "delete", "pod", pod, "--ignore-not-found=true", "--wait=false", "--grace-period=1"], timeout=30)
