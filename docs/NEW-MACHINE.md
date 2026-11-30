# Setting AgentGuard up on a new machine

**Best option:** do not rebuild. Export or clone the working VM (VirtualBox: *File > Export Appliance*; VMware: *Clone*) and
use that. Everything below is the from-scratch path.

> **Honesty note.** The repo parts (steps 1, 5-8) were run on your Kali. The cluster parts (steps 2-4) use the standard upstream
> recipes for kind, Calico and Tetragon and are **not tested by me** (no Docker in my workspace). If a command fails, paste the
> error and I will fix it. `scripts/setup_cluster.sh` runs steps 3-4.

Requirements: Kali/Ubuntu x86-64, 4 CPUs, 8 GB RAM minimum (16 GB if you run a 7b model), 40 GB disk, internet.

## 1. Base tools

```bash
sudo apt update
sudo apt install -y git curl python3 python3-venv python3-pip docker.io
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER" && newgrp docker
docker run --rm hello-world
```

## 2. kind, kubectl, helm

```bash
curl -Lo /tmp/kind https://kind.sigs.k8s.io/dl/v0.27.0/kind-linux-amd64 && sudo install /tmp/kind /usr/local/bin/kind
curl -Lo /tmp/kubectl "https://dl.k8s.io/release/$(curl -Ls https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl" && sudo install /tmp/kubectl /usr/local/bin/kubectl
curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
kind version && kubectl version --client && helm version --short
```

## 3. Get the code

```bash
git clone https://github.com/00hbc000/AgentGuard.git ~/AgentGuard
cd ~/AgentGuard
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt pytest
python -m agentguard.tests.make_fixtures
pytest -q
```

## 4. The cluster: kind + Calico (enforces NetworkPolicy) + Tetragon

```bash
bash scripts/setup_cluster.sh        # 5-10 minutes; safe to run again
kubectl get nodes                    # Ready
kubectl -n kube-system get pods      # calico-node and tetragon Running
```

Why Calico: kind's default network does not enforce NetworkPolicy, and AgentGuard refuses to run a skill if its isolation proof fails.

## 5. Scanners (Cisco + NVIDIA)

```bash
python -m pip install uv
bash scripts/install_scanners.sh     # a few minutes
python -m agentguard.cli scanners    # both AVAILABLE
```

## 6. Sandbox images and acceptance check

```bash
python -m agentguard.cli prepare-sandbox
python scripts/verify_sandbox.py     # must end with ALL CHECKS PASSED
```

## 7. AI agent (optional but expected in the demo)

```bash
curl -fsSL https://ollama.com/install.sh | sh
sudo systemctl edit ollama           # under [Service] add:  Environment="OLLAMA_HOST=0.0.0.0"
sudo systemctl restart ollama
ollama pull qwen2.5:3b
python -m agentguard.cli agent-check # READY
```

## 8. Start the demo

```bash
bash scripts/demo_start.sh --verify
```

Then follow [DEMO.md](DEMO.md).
