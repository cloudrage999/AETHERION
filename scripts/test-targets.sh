#!/usr/bin/env bash
# Starts real test targets for provider tests and prints the environment they need:
#   - a k3s cluster (Kubernetes API) with a service-account token
#   - an OpenSSH server with a fresh client key and a pinned host key
# Usage: eval "$(scripts/test-targets.sh up)"; go test ./providers/...; scripts/test-targets.sh down
set -euo pipefail
DIR=${AETHER_TARGETS_DIR:-/tmp/aeth-targets}
K3S_IMAGE=${K3S_IMAGE:-rancher/k3s:v1.31.4-k3s1}
SSHD_IMAGE=${SSHD_IMAGE:-docker.io/linuxserver/openssh-server:latest}
NET_ARGS=(--network host)

up_k3s() {
  mkdir -p "$DIR/k3s"
  docker rm -f aeth-k3s >/dev/null 2>&1 || true
  docker run -d --name aeth-k3s --privileged "${NET_ARGS[@]}" \
    -e K3S_KUBECONFIG_OUTPUT=/out/kubeconfig.yaml -e K3S_KUBECONFIG_MODE=644 -v "$DIR/k3s:/out" \
    "$K3S_IMAGE" server --disable=traefik,metrics-server --https-listen-port=6443 >/dev/null
  for _ in $(seq 1 90); do
    docker exec aeth-k3s kubectl get --raw /readyz >/dev/null 2>&1 && break
    sleep 2
  done
  docker exec aeth-k3s kubectl -n kube-system create serviceaccount aetherion >/dev/null 2>&1 || true
  docker exec aeth-k3s kubectl create clusterrolebinding aetherion --clusterrole=cluster-admin \
    --serviceaccount=kube-system:aetherion >/dev/null 2>&1 || true
  docker exec aeth-k3s kubectl -n kube-system create token aetherion --duration=24h >"$DIR/k3s/token"
  grep certificate-authority-data "$DIR/k3s/kubeconfig.yaml" | awk '{print $2}' | base64 -d >"$DIR/k3s/ca.pem"
  echo "export AETHER_TEST_K8S_SERVER=https://127.0.0.1:6443"
  echo "export AETHER_TEST_K8S_TOKEN=$DIR/k3s/token"
  echo "export AETHER_TEST_K8S_CA=$DIR/k3s/ca.pem"
}

up_sshd() {
  mkdir -p "$DIR/ssh"
  rm -f "$DIR/ssh/id_ed25519" "$DIR/ssh/id_ed25519.pub"
  docker rm -f aeth-sshd >/dev/null 2>&1 || true
  # A fresh client key, generated with the image's own ssh-keygen.
  docker run --rm --entrypoint ssh-keygen -v "$DIR/ssh:/k" "$SSHD_IMAGE" -q -t ed25519 -N '' -f /k/id_ed25519 >/dev/null
  chmod 600 "$DIR/ssh/id_ed25519"
  # sshd listens on 127.0.0.1:2222 (host network) and accepts only that key for user "aeth".
  docker run -d --name aeth-sshd "${NET_ARGS[@]}" -e PUID=1000 -e PGID=1000 -e USER_NAME=aeth \
    -e PUBLIC_KEY="$(cat "$DIR/ssh/id_ed25519.pub")" -e PASSWORD_ACCESS=false -e SUDO_ACCESS=false "$SSHD_IMAGE" >/dev/null
  for _ in $(seq 1 90); do
    docker exec aeth-sshd sh -c 'test -s /config/ssh_host_keys/ssh_host_ed25519_key.pub' 2>/dev/null && nc -z 127.0.0.1 2222 2>/dev/null && break
    sleep 1
  done
  docker exec aeth-sshd cat /config/ssh_host_keys/ssh_host_ed25519_key.pub >"$DIR/ssh/host_key.pub"
  echo "export AETHER_TEST_SSH_ADDR=127.0.0.1:2222"
  echo "export AETHER_TEST_SSH_USER=aeth"
  echo "export AETHER_TEST_SSH_KEY=$DIR/ssh/id_ed25519"
  echo "export AETHER_TEST_SSH_HOST_KEY=$DIR/ssh/host_key.pub"
}

case "${1:-up}" in
  up) up_k3s; up_sshd ;;
  k3s) up_k3s ;;
  sshd) up_sshd ;;
  down) docker rm -f aeth-k3s aeth-sshd >/dev/null 2>&1 || true ;;
  *) echo "usage: $0 up|k3s|sshd|down" >&2; exit 2 ;;
esac
