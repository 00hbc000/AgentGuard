#!/usr/bin/env bash
# Create the kind cluster AgentGuard expects: name "agentguard", Calico (so NetworkPolicy is enforced) and Tetragon.
#
#     bash scripts/setup_cluster.sh
#
# Safe to run again: each step is skipped when it is already done.
# NOTE: written from the upstream kind/Calico/Tetragon recipes; it has not been run by the author of this repo's tooling
# (the development workspace has no Docker). If a step fails, the message says which one.
set -euo pipefail

CLUSTER="${AGENTGUARD_KIND_CLUSTER:-agentguard}"
CALICO_VERSION="${CALICO_VERSION:-v3.28.2}"

step() { printf '\n== %s\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || { echo "missing command: $1 (see docs/NEW-MACHINE.md step 1-2)"; exit 1; }; }

need docker; need kind; need kubectl; need helm
docker info >/dev/null 2>&1 || { echo "Docker is not running or you are not in the docker group"; exit 1; }

step "1/4 kind cluster '$CLUSTER' (default CNI disabled; Calico is installed next)"
if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  echo "already exists"
else
  cat <<EOF | kind create cluster --name "$CLUSTER" --config -
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: 192.168.0.0/16
EOF
fi
kind export kubeconfig --name "$CLUSTER"

step "2/4 Calico $CALICO_VERSION"
if kubectl -n kube-system get daemonset calico-node >/dev/null 2>&1; then
  echo "already installed"
else
  kubectl apply -f "https://raw.githubusercontent.com/projectcalico/calico/${CALICO_VERSION}/manifests/calico.yaml"
fi
kubectl -n kube-system rollout status daemonset/calico-node --timeout=300s
kubectl wait --for=condition=Ready nodes --all --timeout=300s

step "3/4 Tetragon (kernel-level process monitor)"
if kubectl -n kube-system get daemonset tetragon >/dev/null 2>&1; then
  echo "already installed"
else
  helm repo add cilium https://helm.cilium.io >/dev/null 2>&1 || true
  helm repo update >/dev/null
  helm install tetragon cilium/tetragon -n kube-system
fi
kubectl -n kube-system rollout status daemonset/tetragon --timeout=300s

step "4/4 Check"
kubectl get nodes
kubectl -n kube-system get pods | grep -E "calico-node|tetragon" || true
echo
echo "Cluster ready. Next: python -m agentguard.cli prepare-sandbox && python scripts/verify_sandbox.py"
