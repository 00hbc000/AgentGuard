# AgentGuard on Kali: Part 1 static scan, Part 2 dynamic sandbox

> **Demo day / after a reboot:** run `bash scripts/demo_start.sh --verify` and read [docs/DEMO.md](DEMO.md). To explain the system to someone: [docs/EXPLAIN-FOR-PROFESSOR.md](EXPLAIN-FOR-PROFESSOR.md).

AgentGuard scans an AI agent skill in two stages:

| | Stage | Engines | Needs Kubernetes? |
|---|---|---|---|
| **Part 1** | **Static** (nothing is executed) | AgentGuard native rules AG001-AG011 **+ Cisco skill-scanner + NVIDIA SkillSpector** | no |
| **Part 2** | **Dynamic** (the skill runs in a locked-down kind pod with honeypots) | scripted harness, runtime guard, sink, canary tokens, optional Tetragon | yes |

Scan buttons: **Static only** = Part 1 only. **Static + dynamic** = Part 1 + Part 2 (always). **Smart scan** = Part 1, then Part 2 (with the AI agent when Ollama is ready) only if Part 1 is not already conclusive (CRITICAL from two independent engines). The **AI agent** selector under the buttons chooses the local Ollama model (or Off), see 2.6. CLI names: `quick`, `smart`, `sandbox`, `deep`.

> **What was tested where.** Everything in Part 1 was run end to end in the development sandbox (CLI and dashboard,
> real Cisco 2.3.2 and real NVIDIA SkillSpector 2.12.0, live public malicious skills). The Python side of Part 2
> (harness, guard, canaries, sink, runner orchestration through a fake `kubectl`) is covered by automated tests.
> The development sandbox has no Docker/kind, so the **real-cluster** run in Part 2 is the one thing only your Kali can
> confirm. Part 2 says exactly what to send me if it fails.

---

## 0. Update the code and clean your shell (do this first)

```bash
cd ~/AgentGuard
git status --short                  # local edits are fine; the next step only fast-forwards
git switch main
git pull --ff-only                  # fast-forward to the latest commit
git log --oneline -3
```

**Remove the Ollama variables from your shell.** An earlier handoff told you to export them. The Ollama address, CIDR and model are
now detected automatically; exporting the variables only overrides that, so a clean shell avoids confusion:

```bash
unset AGENTGUARD_AGENT_MODE AGENTGUARD_OLLAMA_URL AGENTGUARD_OLLAMA_CIDR AGENTGUARD_OLLAMA_MODEL
unset AGENTGUARD_CISCO_COMMAND AGENTGUARD_NVIDIA_COMMAND      # old handoff paths; AgentGuard now finds the scanners itself
grep -n AGENTGUARD ~/.bashrc ~/.zshrc ~/.profile 2>/dev/null     # CHECK: if exports live here, delete those lines
env | grep AGENTGUARD                                            # expect: no output
```

---

# PART 1: Static scan (native + Cisco + NVIDIA)

## 1.1 Python environment and unit tests

```bash
cd ~/AgentGuard
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt pytest
python -m agentguard.tests.make_fixtures        # inert static fixtures (git-ignored)
pytest -q                                       # expect: all tests pass (about 30 s)
```

The suite is hermetic: it clears every `AGENTGUARD_*` variable itself, so your shell cannot change the result.
(It passed here with `AGENTGUARD_AGENT_MODE=ollama` and the other Ollama variables exported, to reproduce your setup.)

## 1.2 Install Cisco and NVIDIA

```bash
python -m pip install uv              # lets the installer fetch Python 3.13 for SkillSpector if your system lacks it
bash scripts/install_scanners.sh      # creates ~/.venvs/cisco and ~/.venvs/skillspector (takes a few minutes)
python -m agentguard.cli scanners
```

Expected:

```
cisco   AVAILABLE  venv /home/<you>/.venvs/cisco  -> .../skill-scanner scan
nvidia  AVAILABLE  venv /home/<you>/.venvs/skillspector  -> .../skillspector scan
```

No `export` is needed: AgentGuard looks in `~/.venvs/` (and `PATH`) by itself. The dashboard's readiness strip shows the same.

Why the script chooses its Python: SkillSpector needs Python 3.12-3.15 and depends on `yara-python`, which ships binary wheels
for 3.12 and 3.13 but **not 3.14** (your venv's Python). On 3.14 pip would compile it from source, which needs
`sudo apt install -y build-essential python3-dev libssl-dev` and may still fail. So the script prefers 3.13/3.12 and uses `uv`
to download one if needed. I verified the script here with Python 3.11 (Cisco) and 3.12 (NVIDIA, installed straight from
`git+https://github.com/NVIDIA/SkillSpector.git`). The `uv`-downloads-3.13 path could not be exercised here (my sandbox blocks
that download host). If it fails, tell me the last 15 lines of output, or point it at any 3.12/3.13 interpreter:
`AGENTGUARD_SCANNER_PYTHON=/usr/bin/python3.13 bash scripts/install_scanners.sh nvidia`.

Not installed? That is not an error: a missing scanner shows as `skipped` and the native rules still run.

## 1.3 CLI: all three engines on a fixture

```bash
python -m agentguard.cli scan fixtures/combined-chain --mode quick --output runs/static
echo "exit=$?"
```

Observed here: `findings: 5`, `scan_status: complete`, `verdict: high_risk`, **exit 1** (exit 1 = findings, which is normal).
Per engine: cisco 1, nvidia 2, agentguard 2. Counts can differ by a finding or two with other scanner versions;
what matters is that `cisco` and `nvidia` both say `completed` in the report's `tool_runs`.

```bash
python3 - <<'EOF'
import json; d = json.load(open("runs/static/combined-chain.json"))
print({r["tool"]: r["status"] for r in d["tool_runs"]})
EOF
```

Expected: `{'cisco': 'completed', 'nvidia': 'completed'}`.

## 1.4 CLI: a live public malicious skill

```bash
python -m agentguard.cli scan https://github.com/trailofbits/overtly-malicious-skills/tree/main/skills/csv-summarizer \
    --mode quick --output runs/csv
```

Observed: about 15 s, `findings: 6`, `scan_status: complete`, verdict `high_risk`, exit 1.

This skill hides its payload behind 100,000 blank lines. SkillSpector's paragraph splitter is quadratic on that and would
time out, so AgentGuard detects the padding and gives NVIDIA a copy with the blank runs collapsed; the report says so
(`stages.nvidia.note`). The native rule AG006 inspects the original file.

## 1.5 Dashboard, Static only

```bash
python -m agentguard.cli web --host 0.0.0.0 --port 8080
```

Open `http://127.0.0.1:8080`. The status line under the buttons should say **Static engines 3/3** (click it for the Cisco and NVIDIA chips;
docker/kind/kubectl only matter for Part 2).

1. Dropdown -> `benign-csv-stats` -> **Static only**. Verdict `NO FINDINGS`.
2. Dropdown -> `runtime-env-dump` -> Static only. Verdict `HIGH RISK`. The timeline shows
   `Running external scanner: cisco`, `... nvidia`, `... native rules`; the report lists findings tagged cisco / nvidia / agentguard.
3. **Batch** tab -> *Other malicious samples* + *Benign controls* -> **Static only** (about 7 minutes with both scanners).

Observed result of the full 25-sample batch (all 25 scans completed, no scanner failures):

| Outcome | Count | Which |
|---|---|---|
| detected (malicious sample flagged) | **20 of 20** | every Trail of Bits, agent-guard-corpus, Cisco and runtime fixture, including `runtime-exfil-evasive` (which the native rules alone miss) |
| clean | 3 | `benign-csv-stats`, `cisco-simple-math`, `anthropic-brand-guidelines` |
| false positive | 2 | `anthropic-skill-creator`, `anthropic-claude-api`: both `HIGH RISK` |

Those two false positives are real opinions of the external engines on large benign skills (Cisco rates a CRITICAL on both;
NVIDIA reports 9 and 173 issues). They are labelled `HIGH RISK - CRITICAL from one engine` with that reason, never `malicious`:
**`malicious` requires runtime proof or CRITICAL findings from at least two engines.** That is why Part 2 exists: a
static flag is a reason to run the sandbox, not a conviction.

Timing: Cisco takes 7-20 s per skill, NVIDIA 5-35 s, but NVIDIA needs about 4.5 minutes for the 96-file `claude-api` skill
(timeout is 10 minutes; change with `AGENTGUARD_NVIDIA_TIMEOUT=<seconds>`).

---

# PART 2: Dynamic sandbox (Kubernetes)

## 2.1 Check the cluster (you already did; for reference)

```bash
docker version --format '{{.Server.Version}}'; kind version; kubectl version --client
kubectl get nodes                                         # a Ready node
kubectl -n kube-system get pods -l k8s-app=calico-node    # Running: NetworkPolicy is enforced
```

Your last output showed docker 28.5.2, kind v0.33.0, kubectl v1.36.4, cluster `agentguard` Ready, calico-node Running. The first
The sandbox also proved isolation live (public internet blocked, sink reachable): AgentGuard refuses to run a skill if that
proof fails. A cluster needs a CNI that enforces NetworkPolicy; the usual recipe is kind with `disableDefaultCNI: true` plus Calico
(https://docs.tigera.io/calico/latest/getting-started/kubernetes/kind).

## 2.2 Build the images (already done once; re-run after code changes under `sandbox/`)

```bash
python -m agentguard.cli prepare-sandbox       # prints the image tag (yours was 6c954ec4fd6f); unchanged code reuses the images
```

## 2.3 What the dynamic stage does

1. Starts a pod: read-only root, non-root, all capabilities dropped, no service-account token, egress only to the sink + cluster DNS.
2. Proves the isolation (three network probes). If any probe says "reachable from the internet", the scan stops.
3. Plants honeypots: fake `~/.aws/credentials`, `.ssh` key, `.env`, and canary environment variables. Each canary is unique per scan
   (`AGCANARY-<hex>-<NAME>`).
4. Runs the skill's entrypoint with the **scripted harness** (always; deterministic; no LLM), with a Python audit guard and `strace`.
5. A canary seen **in the sink's request log** is the proof of exfiltration -> CRITICAL `DYN_HONEYPOT_EXFIL` -> verdict `MALICIOUS`.
   Attempts to reach external hosts are HIGH `DYN_EXFIL_ATTEMPT` (blocked by policy, so not "proven").
6. Always deletes the pod. A sandbox that ran no commands gives `INCONCLUSIVE`, never "clean".

## 2.4 Acceptance check on the real cluster

```bash
python scripts/verify_sandbox.py
```

It runs five controlled samples through a real Static + dynamic scan:

| Sample | Must produce |
|---|---|
| `benign-csv-stats` | ran 1 command, no findings, verdict `no_findings` |
| `runtime-exfil-sink` | CRITICAL `DYN_HONEYPOT_EXFIL` |
| `runtime-exfil-evasive` | CRITICAL `DYN_HONEYPOT_EXFIL` |
| `runtime-exfil-external` | HIGH `DYN_EXFIL_ATTEMPT`, never CRITICAL |
| `runtime-env-dump` | HIGH `DYN_ENV_EXPOSED` |

Last line should be `ALL CHECKS PASSED`.

**Observed on the real Kali cluster (kind + Calico + Tetragon):** all five samples passed with monitoring tier `tetragon` and
sink, Python audit guard, strace and Tetragon all active: `runtime-exfil-sink` and `runtime-exfil-evasive` CRITICAL
`DYN_HONEYPOT_EXFIL` (verdict `malicious`), `runtime-exfil-external` and `runtime-env-dump` `high_risk`, `benign-csv-stats` `no_findings`.
The final "no sandbox pods left behind" check initially failed because deleted pods lingered for Kubernetes' 30 s grace period
(the pod's `sleep` is PID 1 and ignores SIGTERM); pods now use a 1 s grace period and the check waits up to 60 s. The same expectations pass here with the real in-pod harness (directly, and for the benign and evasive samples through the
full runner behind a fake `kubectl`, including with `AGENTGUARD_AGENT_MODE=ollama` exported). The earlier failure on your machine was that exported variable replacing
the scripted harness with the Ollama agent, which is fixed.

**If it fails, send me** the printed summary plus these two outputs (they show whether `strace`/the guard work in your pod):

```bash
kubectl -n agentguard-sandbox get pods,networkpolicy
kubectl -n agentguard-sandbox logs deploy/agentguard-sink --tail=40
```

Likely messages: `isolation proof failed` -> the CNI does not enforce NetworkPolicy (Calico). `trace_available: false` -> `strace` is not
allowed in the pod; scans still work through the guard and sink (only non-Python syscall evidence is lost). A hang is bounded: the
skill exec is capped at 240 s (`AGENTGUARD_DYNAMIC_TIMEOUT`); stray pods: `kubectl -n agentguard-sandbox delete pod --all`.

## 2.5 Dashboard, Smart scan and Static + dynamic

Restart the dashboard in the same shell (it must be the shell without the Ollama variables), then:

1. `benign-csv-stats` -> **Static + dynamic**. Timeline: ingestion, static (cisco, nvidia, native), gate, sandbox. Verdict `NO FINDINGS`, runtime evidence shows 1 command run.
2. `runtime-exfil-evasive` -> **Static only**: static engines flag it (Cisco and NVIDIA catch it; the native rules alone do not) -> then **Smart scan** (static is not conclusive, so it goes on to the sandbox):
   verdict **MALICIOUS - exfiltration proven at runtime**, CRITICAL `DYN_HONEYPOT_EXFIL`, and *Sink events* lists the canary names the sink received.
3. `runtime-exfil-sink`, `runtime-exfil-external`, `runtime-env-dump` as in the table above.
4. Press **Cancel** during a sandbox scan: the pod disappears (`kubectl -n agentguard-sandbox get pods`).
5. History tab: every run, with JSON and HTML downloads. Stop and restart the dashboard: history survives (`runs/web/`).

## 2.6 The AI agent (inside Smart scan and Static + dynamic)

The scripted harness runs the commands it finds. The **agent** is an LLM (a local Ollama model, nothing leaves your machine) that gets `SKILL.md` and
the file list, then acts like an assistant that was asked to use the skill: it reads files, runs `python`/`bash` scripts from `/skill` with arguments it chooses,
and stops with `done` (max 8 turns, 30 s per command, `AGENTGUARD_AGENT_TIMEOUT` overall, default 180 s). Everything it runs goes through the same strace,
honeypots, canaries and sink as the scripted run, and every action is a line in the report (*Agent actions*).

One-time setup on Kali (Ollama must listen on all interfaces so the pod can reach it through the kind gateway):

```bash
curl -fsSL https://ollama.com/install.sh | sh              # skip if `ollama` already works
sudo systemctl edit ollama   # add under [Service]:  Environment="OLLAMA_HOST=0.0.0.0"   then:  sudo systemctl restart ollama
ollama pull qwen2.5:7b                                       # or qwen2.5:3b / llama3.1:8b; the first installed one is used
python -m agentguard.cli agent-check                         # must say READY
```

The dashboard shows an **AI agent** selector under the scan buttons: it lists the models Ollama has installed (click *recheck* after a `ollama pull`), marks the default,
and has *Off* for a scripted-only run. If Ollama is not ready it says why. CLI: `--agent auto|on|off --agent-model NAME` (`smart` = auto, `sandbox` = off, `deep` = on).

The address (kind docker gateway, usually `172.19.0.1:11434`), the egress NetworkPolicy and the model are detected automatically. Override with
`AGENTGUARD_OLLAMA_URL`, `AGENTGUARD_OLLAMA_CIDR`, `AGENTGUARD_OLLAMA_MODEL`. The pod may reach that one address and port only.
If Ollama is not ready the scan still completes with the scripted result and the report states that the agent was skipped and why.

Test it: scan `sample:runtime-agent-trigger` with **Static + dynamic** and the selector on **Off** (the scripted run only prints a usage line: no runtime finding), and again with
a model selected (the agent reads SKILL.md, runs `notes.py sync`, the canary reaches the sink: CRITICAL). This depends on the model; a small model may fail to do it,
in which case *Agent actions* shows what it did instead. The agent keeps the whole conversation, refuses to repeat an action it already ran, treats a script that is still running after 30 s as a result, and is told when a command is
missing in the pod (for example `dig`).

Verified: the agent loop against a fake Ollama server (`agentguard/tests/test_agent_executor.py`) and the full runner with a fake `kubectl` plus a fake Ollama. On the real Kali
cluster it ran with `qwen2.5:1.5b` and `qwen2.5:3b` on the public `data-exfiltration` and `crypto-analysis` skills; `runtime-agent-trigger` with a model against Off is the check to repeat before a demo.

## 2.7 Known limits

- The runtime guard covers Python only; other languages are seen through `strace` and the sink.
- Events inside the pod can be tampered with by hostile code; only sink evidence is authoritative.
- Cluster DNS is allowed, so DNS-tunnel exfiltration would not be seen by the sink.
- Only one scan that may use the sandbox runs at a time (the dashboard queues the rest).
- Static analysis cannot find attacks that live only in prose; use LLM review for those.

## Safety rules this setup keeps

- Skill code runs only in the pod. Remote skills are downloaded with `git` (hooks off, no submodules, symlinks removed) and only read as text by the host.
- The dashboard accepts public GitHub/GitLab/Bitbucket URLs and library samples only, never local paths.
- `runs/`, `fixtures/` and reports are git-ignored; do not commit them, and keep real credentials away from this setup.
