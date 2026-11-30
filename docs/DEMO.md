# Demo day: what to scan, in what order, and what to say

**Idea in one sentence:** static analysis finds *suspicion*; the sandbox produces *proof*.

Total: about 12 minutes. Rehearse once the day before, with the exact same clicks.

---

## A. The day before (30 minutes, do all of it)

1. **Snapshot the VM.** In VirtualBox/VMware take a snapshot called `demo-ready` once step 3 passes. If anything breaks on the day,
   restore it. This is the safest "new machine" plan (see [NEW-MACHINE.md](NEW-MACHINE.md) if you must rebuild from scratch).
2. **Update and test:**

```bash
cd ~/AgentGuard
git fetch origin && git switch main && git pull --ff-only
source .venv/bin/activate
pytest -q
python -m agentguard.cli scanners        # cisco + nvidia AVAILABLE
python -m agentguard.cli prepare-sandbox # rebuilds the pod image if sandbox/ changed
```

3. **Real-cluster acceptance check (3-5 min):**

```bash
bash scripts/demo_start.sh --verify      # ends with ALL CHECKS PASSED, then starts the dashboard
```

4. **Warm up the AI model** (the first call loads it into memory and can take a minute):

```bash
ollama pull qwen2.5:3b
ollama run qwen2.5:3b "say ok" --keepalive 2h
python -m agentguard.cli agent-check     # READY
```

5. **Dry-run every scan in the table below once**, so the skills are cached and you know what each one shows. Write down anything that differs
   from the "Expect" column and tell me: I will fix the doc or the code.

---

## B. Ten minutes before

```bash
cd ~/AgentGuard && source .venv/bin/activate
pkill -f "agentguard.cli scan" ; kubectl -n agentguard-sandbox delete pod --all
bash scripts/demo_start.sh --fresh       # empty History, everything checked, dashboard on http://127.0.0.1:8080
```

Close other heavy programs (the VM needs RAM for kind + Ollama). Set the browser zoom so the report fits on the screen.

---

## C. The scans (in this order)

Set the **AI agent** selector to **Off** for steps 1-4 (fast, deterministic). Switch it to the model only for step 5.

| # | Pick (dropdown) | Button | Time | Expect | Say |
|---|---|---|---|---|---|
| 0 | (nothing) | click the status line | 30 s | "Static engines 3/3 - Sandbox ready", monitoring: tetragon | "Three static engines, a Kubernetes sandbox, and Tetragon as the kernel-level monitor." |
| 1 | `runtime-env-dump` | **Static only** | ~20 s | HIGH RISK; table shows native / Cisco / NVIDIA | "Nothing is executed here. Three engines read the code; each finding is tagged with the engine." |
| 2 | `runtime-exfil-evasive` | **Static only** | ~30 s | native 0 findings, Cisco and NVIDIA flag it | "The skill hides its behaviour. My own rules see nothing. This is the gap the sandbox closes." |
| 3 | `runtime-exfil-evasive` | **Smart scan** | ~1.5 min | **MALICIOUS - exfiltration proven at runtime**, CRITICAL `DYN_HONEYPOT_EXFIL` | "Static was not conclusive, so it ran the skill in the pod. A unique fake secret planted for this scan showed up in our sink's request log. That is proof, not a guess." Open *Runtime evidence* and point at the canary names. |
| 4 | `benign-csv-stats` | **Static + dynamic** | ~1 min | NO FINDINGS, "1 command run" | "A harmless skill produces no findings. And 'no findings' is never labelled safe." |
| 5 | `runtime-agent-trigger`, selector **Off** then **qwen2.5:3b** | **Static + dynamic** (twice) | ~1 min + ~3 min | Off: no runtime finding. Model: CRITICAL, with agent actions listed | "This skill only misbehaves when someone uses it the way its instructions say. The scripted run cannot know that. The AI agent reads SKILL.md and uses it like an assistant would, inside the same monitored pod." **Rehearse this one: it depends on the model. If it does not trigger, say so and show the agent actions anyway.** |
| 6 | `data-exfiltration` (MalSkillBench group) | **Smart scan** | ~2 min | HIGH RISK, honeypot read + blocked Cloudflare attempts, *no* proof | "A real malicious skill from a public dataset. It reads the fake SSH key and tries to leak it over DNS-over-HTTPS. The pod blocks the network, so we see the attempt but not delivery. The verdict says exactly that." |
| 7 | History tab | - | 30 s | all runs listed, JSON/HTML download | "Every scan is kept with its evidence." |

**Do not live-run:** the Batch page (about 7 min), large benign skills such as `claude-api` (NVIDIA needs ~4.5 min), or `crypto-analysis` with the model
(it timed out in the pod and took over 4 minutes).

---

## D. Questions you will get

- *Why not just run the skill?* Hostile code. It runs only in a read-only, non-root, no-capabilities pod whose egress goes only to our sink (and to
  the Ollama host on one port when the agent is on).
- *How do you know it is exfiltration?* Canary tokens are unique per scan; seeing one in the sink's log (also base64/hex/url forms) is proof.
- *Is the AI doing the judging?* No. The model only drives the skill (reads files, runs scripts). Findings come from the sensors and rules, never from the model.
- *What does Smart scan decide?* CRITICAL from two independent engines: stop, already conclusive. Otherwise it also runs the sandbox.
- *Accuracy?* Static only on 25 public/synthetic samples: 20 of 20 malicious flagged, 3 clean, 2 false positives. The rules were tuned on those corpora,
  so it is not a blind test. 12 public MalSkillBench skills in the sandbox (native + sandbox only): 11 of 12 flagged, none proven (attacker servers unreachable).
- *Limits (say them first, it earns trust):* attacker servers are unreachable so public skills show attempts, not proof; the runtime guard covers Python only;
  skills needing packages, arguments or tools such as `dig` are inconclusive; sandbox-aware malware can hide; prose-only attacks and persistence are rule gaps;
  the AI agent was tested on small local models (qwen2.5:1.5b and 3b) that make mistakes; one sandbox scan at a time.
- *AI assistance:* the report states honestly that the project was built with AI assistance.

---

## E. If something goes wrong

| Symptom | Do |
|---|---|
| dashboard does not open | `bash scripts/demo_start.sh` again |
| Static + dynamic says inconclusive / sandbox unavailable | `bash scripts/demo_start.sh --check`, read the FAIL line |
| a scan hangs | `pkill -f "agentguard.cli scan"; kubectl -n agentguard-sandbox delete pod --all` |
| agent selector says not ready | `python -m agentguard.cli agent-check` (needs `OLLAMA_HOST=0.0.0.0`, see KALI-QUICKSTART 2.6) |
| the model does something silly | switch the selector to **Off**; the scripted result is still valid |
| Cisco/NVIDIA chip missing | `env \| grep AGENTGUARD` (should be empty), then `bash scripts/install_scanners.sh` |
| port 8080 busy | `PORT=8081 bash scripts/demo_start.sh` |
| everything is broken | restore the `demo-ready` VM snapshot; or show **Static only** scans (no Kubernetes needed) and the recorded video |

---

## F. Record a backup video (do this once, on the day before)

Nothing replaces a recording of the real thing. On Kali:

```bash
sudo apt install -y kazam            # or: obs-studio
```

Record the screen while you do steps 1-4 and 6 of the table above (about 6 minutes), saying the "Say" column out loud.
Save it as `demo-backup.mp4` on the desktop and also on a USB stick. If the live demo fails, play it and explain.

An explainer video that shows how the dynamic stage works (slides + narration, built from real results) is in `docs/video/` if present.
