#!/usr/bin/env bash
# Starts real test targets for provider tests and prints the environment they need:
#   - a k3s cluster (Kubernetes API) with a service-account token
#   - an OpenSSH server with a fresh client key and a pinned host key
# Usage: eval "$(scripts/test-targets.sh up)"; go test ./providers/...; scripts/test-targets.sh down
set -euo pipefail
DIR=${AETHER_TARGETS_DIR:-/tmp/aeth-targets}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
K3S_IMAGE=${K3S_IMAGE:-rancher/k3s:v1.31.4-k3s1}
SSHD_IMAGE=${SSHD_IMAGE:-docker.io/linuxserver/openssh-server:latest}
NET_ARGS=(--network host)

up_k3s() {
  # A test node shares the developer's disk: the default eviction thresholds (10-15% free) would
  # taint it with disk-pressure on any well-used machine, so they are set to 1%.
  mkdir -p "$DIR/k3s"
  docker rm -f aeth-k3s >/dev/null 2>&1 || true
  docker run -d --name aeth-k3s --privileged "${NET_ARGS[@]}" \
    -e K3S_KUBECONFIG_OUTPUT=/out/kubeconfig.yaml -e K3S_KUBECONFIG_MODE=644 -v "$DIR/k3s:/out" \
    "$K3S_IMAGE" server --disable=traefik,metrics-server --https-listen-port=6443 \
    '--kubelet-arg=eviction-hard=imagefs.available<1%,nodefs.available<1%' >/dev/null
  for _ in $(seq 1 90); do
    docker exec aeth-k3s kubectl get --raw /readyz >/dev/null 2>&1 && break
    sleep 2
  done
  # /readyz can answer before the node registers; wait for the default service account too.
  for _ in $(seq 1 90); do
    docker exec aeth-k3s kubectl -n kube-system get serviceaccount default >/dev/null 2>&1 && break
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
  # A fresh client key, owned by the user running the tests (the host's ssh-keygen when there
  # is one; otherwise the image's, then handed over, since the container writes as root).
  if command -v ssh-keygen >/dev/null; then
    ssh-keygen -q -t ed25519 -N '' -f "$DIR/ssh/id_ed25519"
  else
    docker run --rm --entrypoint ssh-keygen -v "$DIR/ssh:/k" "$SSHD_IMAGE" -q -t ed25519 -N '' -f /k/id_ed25519 >/dev/null
    [ "$(id -u)" = 0 ] || sudo chown "$(id -u):$(id -g)" "$DIR/ssh/id_ed25519" "$DIR/ssh/id_ed25519.pub"
  fi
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

up_data() {
  # Data stores and brokers, each on its default port on 127.0.0.1 (host network), with
  # credentials that exist only for these tests.
  mkdir -p "$DIR/s3"
  cat >"$DIR/s3/s3.json" <<'JSON'
{"identities":[{"name":"aeth","credentials":[{"accessKey":"aethtestkey","secretKey":"aeth-test-secret-key"}],"actions":["Admin","Read","Write","List","Tagging"]}]}
JSON
  docker rm -f aeth-mysql aeth-valkey aeth-mongo aeth-redpanda aeth-kafka aeth-rabbitmq aeth-clickhouse aeth-s3 aeth-mssql aeth-webdav aeth-smb aeth-nats >/dev/null 2>&1 || true
  docker run -d --name aeth-nats "${NET_ARGS[@]}" nats:2.10-alpine -js -a 127.0.0.1 -p 4222 >/dev/null
  docker run -d --name aeth-webdav "${NET_ARGS[@]}" -e AUTH_TYPE=Basic -e USERNAME=aeth -e PASSWORD=aeth-test-pw bytemark/webdav:2.4 >/dev/null
  docker run -d --name aeth-smb "${NET_ARGS[@]}" dperson/samba:latest -p -u "aeth;aeth-test-pw" -s "share;/share;yes;no;no;aeth;aeth" >/dev/null
  docker run -d --name aeth-mssql "${NET_ARGS[@]}" -e ACCEPT_EULA=Y -e 'MSSQL_SA_PASSWORD=Aeth-test-pw1!' -e MSSQL_PID=Developer mcr.microsoft.com/mssql/server:2022-latest >/dev/null
  docker run -d --name aeth-mysql "${NET_ARGS[@]}" -e MYSQL_ROOT_PASSWORD=aeth-test-pw mysql:8.4 >/dev/null
  docker run -d --name aeth-valkey "${NET_ARGS[@]}" valkey/valkey:8-alpine valkey-server --bind 127.0.0.1 --requirepass aeth-test-pw >/dev/null
  docker run -d --name aeth-mongo "${NET_ARGS[@]}" -e MONGO_INITDB_ROOT_USERNAME=aeth -e MONGO_INITDB_ROOT_PASSWORD=aeth-test-pw mongo:7 --bind_ip 127.0.0.1 >/dev/null
  docker run -d --name aeth-redpanda "${NET_ARGS[@]}" redpandadata/redpanda:latest redpanda start --mode dev-container --smp 1 \
    --kafka-addr 127.0.0.1:9092 --advertise-kafka-addr 127.0.0.1:9092 --rpc-addr 127.0.0.1:33145 --advertise-rpc-addr 127.0.0.1:33145 >/dev/null
  docker run -d --name aeth-kafka "${NET_ARGS[@]}" -e KAFKA_NODE_ID=1 -e KAFKA_PROCESS_ROLES=broker,controller \
    -e KAFKA_LISTENERS=PLAINTEXT://127.0.0.1:9094,CONTROLLER://127.0.0.1:9095 -e KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://127.0.0.1:9094 \
    -e KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER -e KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT \
    -e KAFKA_CONTROLLER_QUORUM_VOTERS=1@127.0.0.1:9095 -e KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1 \
    -e KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=1 -e KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=1 apache/kafka:3.9.0 >/dev/null
  docker run -d --name aeth-rabbitmq "${NET_ARGS[@]}" -e RABBITMQ_DEFAULT_USER=aeth -e RABBITMQ_DEFAULT_PASS=aeth-test-pw rabbitmq:3-management-alpine >/dev/null
  docker run -d --name aeth-clickhouse "${NET_ARGS[@]}" -e CLICKHOUSE_USER=aeth -e CLICKHOUSE_PASSWORD=aeth-test-pw clickhouse/clickhouse-server:24.8-alpine >/dev/null
  docker run -d --name aeth-s3 "${NET_ARGS[@]}" -v "$DIR/s3:/etc/aeth" chrislusf/seaweedfs@sha256:ac75168c58bd25cb9a01ae7e41647373c53a20894ed5696f3aa2d17f12a29e6f server -ip=127.0.0.1 -s3 -s3.port=8333 -s3.config=/etc/aeth/s3.json -dir=/data -volume.max=400 -master.volumeSizeLimitMB=64 >/dev/null
  for p in 3306 6379 27017 9092 9094 15672 8123 8333 1433 80 445 4222; do
    for _ in $(seq 1 120); do nc -z 127.0.0.1 $p 2>/dev/null && break; sleep 1; done
  done
  sleep 5
  echo "export AETHER_TEST_MYSQL=127.0.0.1:3306 AETHER_TEST_MYSQL_PASSWORD=aeth-test-pw"
  echo "export AETHER_TEST_VALKEY=127.0.0.1:6379 AETHER_TEST_VALKEY_PASSWORD=aeth-test-pw"
  echo "export AETHER_TEST_MONGO=127.0.0.1:27017 AETHER_TEST_MONGO_PASSWORD=aeth-test-pw"
  echo "export AETHER_TEST_REDPANDA=127.0.0.1:9092 AETHER_TEST_KAFKA=127.0.0.1:9094"
  echo "export AETHER_TEST_RABBITMQ=http://127.0.0.1:15672 AETHER_TEST_RABBITMQ_PASSWORD=aeth-test-pw"
  echo "export AETHER_TEST_CLICKHOUSE=http://127.0.0.1:8123 AETHER_TEST_CLICKHOUSE_PASSWORD=aeth-test-pw"
  echo "export AETHER_TEST_S3=http://127.0.0.1:8333 AETHER_TEST_S3_KEY=aethtestkey AETHER_TEST_S3_SECRET=aeth-test-secret-key"
  echo "export AETHER_TEST_WEBDAV=http://127.0.0.1:80 AETHER_TEST_WEBDAV_PASSWORD=aeth-test-pw"
  echo "export AETHER_TEST_SMB=127.0.0.1:445 AETHER_TEST_SMB_PASSWORD=aeth-test-pw"
  echo "export AETHER_TEST_NATS=nats://127.0.0.1:4222"
  echo "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock"
  echo "export AETHER_TEST_MSSQL=127.0.0.1:1433 AETHER_TEST_MSSQL_PASSWORD=Aeth-test-pw1!"
}

up_observability() {
  # Observability and delivery tools on 127.0.0.1 (host network).
  docker rm -f aeth-registry aeth-jaeger aeth-grafana aeth-loki aeth-alertmanager aeth-tempo >/dev/null 2>&1 || true
  mkdir -p "$DIR/tempo"
  cat > "$DIR/tempo/tempo.yaml" <<'YAML'
server: {http_listen_port: 3200, grpc_listen_port: 9098}
distributor:
  receivers: {otlp: {protocols: {http: {endpoint: "0.0.0.0:4328"}}}}
ingester: {max_block_duration: 1m}
storage:
  trace: {backend: local, wal: {path: /tmp/tempo/wal}, local: {path: /tmp/tempo/blocks}}
YAML
  docker run -d --name aeth-tempo "${NET_ARGS[@]}" -v "$DIR/tempo/tempo.yaml:/etc/tempo.yaml:ro" grafana/tempo:2.6.1 -config.file=/etc/tempo.yaml >/dev/null
  docker run -d --name aeth-registry "${NET_ARGS[@]}" -e REGISTRY_HTTP_ADDR=127.0.0.1:5000 -e REGISTRY_STORAGE_DELETE_ENABLED=true registry:2 >/dev/null
  docker run -d --name aeth-jaeger "${NET_ARGS[@]}" -e COLLECTOR_OTLP_ENABLED=true jaegertracing/all-in-one:1.62.0 >/dev/null
  docker run -d --name aeth-grafana "${NET_ARGS[@]}" -e GF_SECURITY_ADMIN_PASSWORD=aeth-test-pw -e GF_SERVER_HTTP_ADDR=127.0.0.1 \
    -e GF_ANALYTICS_REPORTING_ENABLED=false -e GF_ANALYTICS_CHECK_FOR_UPDATES=false grafana/grafana:11.3.0 >/dev/null
  docker run -d --name aeth-loki "${NET_ARGS[@]}" grafana/loki:3.2.1 -config.file=/etc/loki/local-config.yaml -server.grpc-listen-port=9097 >/dev/null
  docker run -d --name aeth-alertmanager "${NET_ARGS[@]}" prom/alertmanager:v0.27.0 --config.file=/etc/alertmanager/alertmanager.yml \
    --web.listen-address=127.0.0.1:9093 --cluster.listen-address= >/dev/null
  for p in 5000 16686 4318 3000 3100 9093 3200 4328; do
    for _ in $(seq 1 120); do nc -z 127.0.0.1 $p 2>/dev/null && break; sleep 1; done
  done
  echo "export AETHER_TEST_REGISTRY=http://127.0.0.1:5000"
  echo "export AETHER_TEST_JAEGER=http://127.0.0.1:16686 AETHER_TEST_OTLP=http://127.0.0.1:4318"
  echo "export AETHER_TEST_GRAFANA=http://127.0.0.1:3000 AETHER_TEST_GRAFANA_PASSWORD=aeth-test-pw"
  echo "export AETHER_TEST_LOKI=http://127.0.0.1:3100"
  echo "export AETHER_TEST_ALERTMANAGER=http://127.0.0.1:9093"
  echo "export AETHER_TEST_TEMPO=http://127.0.0.1:3200 AETHER_TEST_TEMPO_OTLP=http://127.0.0.1:4328"
}

up_ansible() {
  # An Ubuntu host with OpenSSH and Python 3 on 127.0.0.1:2223 for the Ansible provider; it
  # accepts the same fresh client key as the OpenSSH target.
  mkdir -p "$DIR/ssh"
  [ -s "$DIR/ssh/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -f "$DIR/ssh/id_ed25519"
  docker rm -f aeth-ansible-host >/dev/null 2>&1 || true
  docker build -q -t aetherion/ansible-host:test "$(dirname "$0")/targets/ansible-host" >/dev/null
  docker run -d --name aeth-ansible-host "${NET_ARGS[@]}" -e PUBLIC_KEY="$(cat "$DIR/ssh/id_ed25519.pub")" aetherion/ansible-host:test >/dev/null
  for _ in $(seq 1 60); do nc -z 127.0.0.1 2223 2>/dev/null && break; sleep 1; done
  docker exec aeth-ansible-host cat /etc/ssh/ssh_host_ed25519_key.pub >"$DIR/ssh/ansible_host_key.pub"
  echo "export AETHER_TEST_ANSIBLE_ADDR=127.0.0.1:2223 AETHER_TEST_ANSIBLE_HOST_KEY=$DIR/ssh/ansible_host_key.pub AETHER_TEST_ANSIBLE_KEY=$DIR/ssh/id_ed25519"
}

up_prometheus() {
  # Prometheus 3.0 on 127.0.0.1:9090 with exemplar storage; tests serve the scraped endpoint.
  docker rm -f aeth-prometheus >/dev/null 2>&1 || true
  docker run -d --name aeth-prometheus "${NET_ARGS[@]}" -v "$ROOT/scripts/targets/prometheus:/etc/prometheus:ro" prom/prometheus:v3.0.1 \
    --config.file=/etc/prometheus/prometheus.yml --enable-feature=exemplar-storage --web.listen-address=127.0.0.1:9090 >/dev/null
  for _ in $(seq 1 30); do curl -sf http://127.0.0.1:9090/-/ready >/dev/null && break; sleep 1; done
  echo "export AETHER_TEST_PROMETHEUS=http://127.0.0.1:9090"
}

up_pgvector() {
  # PostgreSQL 17 with the pgvector extension, for vector collections (CAP-AIC-009).
  docker rm -f aeth-pgvector >/dev/null 2>&1 || true
  docker run -d --name aeth-pgvector -p 127.0.0.1:5461:5432 -e POSTGRES_PASSWORD=aeth-test-pw pgvector/pgvector:pg17 >/dev/null
  for _ in $(seq 1 30); do docker exec aeth-pgvector pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1 && break; sleep 1; done
  echo "export AETHER_TEST_PGVECTOR=127.0.0.1:5461 AETHER_TEST_PGVECTOR_PASSWORD=aeth-test-pw"
}

up_oracle() {
  # Oracle Database 23ai Free (about 6.5 GB image; not part of "up"), for CAP-INT-050.
  docker rm -f aeth-oracle >/dev/null 2>&1 || true
  docker run -d --name aeth-oracle -p 127.0.0.1:1522:1521 -e ORACLE_PASSWORD=AethOra-Test-2026 gvenzl/oracle-free:23-slim-faststart >/dev/null
  for _ in $(seq 1 180); do docker logs aeth-oracle 2>&1 | grep -q "DATABASE IS READY TO USE" && break; sleep 2; done
  echo "export AETHER_TEST_ORACLE=127.0.0.1:1522 AETHER_TEST_ORACLE_PASSWORD=AethOra-Test-2026"
}

up_libvirt() {
  # libvirtd with the QEMU driver (TCG when there is no /dev/kvm) on 127.0.0.1:16509, with a
  # directory storage pool "default" and a NAT network "default", for CAP-INT-010. The
  # container is privileged (QEMU and libvirt need it) but has its own network namespace.
  docker rm -f aeth-libvirt aeth-libvirt-b >/dev/null 2>&1 || true
  docker build -q -t aetherion/libvirt-host:test "$(dirname "$0")/targets/libvirt-host" >/dev/null
  docker run -d --init --privileged --name aeth-libvirt -p 127.0.0.1:16509:16509 aetherion/libvirt-host:test >/dev/null
  for _ in $(seq 1 30); do docker exec aeth-libvirt virsh -c qemu:///system version >/dev/null 2>&1 && break; sleep 1; done
  docker exec aeth-libvirt sh -c 'virsh pool-define-as default dir --target /var/lib/libvirt/images >/dev/null && virsh pool-build default >/dev/null && virsh pool-start default >/dev/null
    virsh net-info default >/dev/null 2>&1 && virsh net-start default >/dev/null 2>&1 || true' 
  echo "export AETHER_TEST_LIBVIRT=127.0.0.1:16509"
  # A second host for virtual machine migrations (CAP-MIG-023), with the same pool path.
  docker rm -f aeth-libvirt-b >/dev/null 2>&1 || true
  docker run -d --init --privileged --name aeth-libvirt-b -p 127.0.0.1:16510:16509 aetherion/libvirt-host:test >/dev/null
  for _ in $(seq 1 30); do docker exec aeth-libvirt-b virsh -c qemu:///system version >/dev/null 2>&1 && break; sleep 1; done
  docker exec aeth-libvirt-b sh -c 'virsh pool-define-as default dir --target /var/lib/libvirt/images >/dev/null && virsh pool-build default >/dev/null && virsh pool-start default >/dev/null
    virsh net-info default >/dev/null 2>&1 && virsh net-start default >/dev/null 2>&1 || true'
  echo "export AETHER_TEST_LIBVIRT_B=127.0.0.1:16510"
}

up_perf() {
  # Linux perf in a container, for TestLivePerf (CAP-INT-076).
  docker build -q -t aetherion/perf-host:test "$(dirname "$0")/targets/perf-host" >/dev/null
  echo "export AETHER_TEST_PERF_IMAGE=aetherion/perf-host:test"
}

up_nfs() {
  # NFS-Ganesha 4.3 (NFSv3 + MOUNT over TCP) exporting a tmpfs at /export/data, for TestLiveNFS
  # (CAP-INT-061). The VFS backend needs file handles, which overlayfs lacks; tmpfs has them.
  docker rm -f aeth-nfs >/dev/null 2>&1 || true
  docker build -q -t aetherion/nfs-ganesha:test "$(dirname "$0")/targets/nfs-ganesha" >/dev/null
  docker run -d --privileged --name aeth-nfs --tmpfs /export/data:rw,mode=0755 \
    -p 127.0.0.1:2049:2049 -p 127.0.0.1:20048:20048 -p 127.0.0.1:111:111 aetherion/nfs-ganesha:test >/dev/null
  for _ in $(seq 1 30); do docker exec aeth-nfs rpcinfo -p 2>/dev/null | grep -q mountd && break; sleep 1; done
  echo "export AETHER_TEST_NFS=127.0.0.1"
}

up_harbor() {
  # Harbor 2.12.2 from its Docker Hub images (CAP-INT-030): goharbor/prepare renders the
  # Compose project from scripts/targets/harbor/harbor.yml, published on 127.0.0.1:8090.
  local dir=/tmp/aeth-harbor
  (cd "$dir/compose" 2>/dev/null && docker compose -p aeth-harbor down -v >/dev/null 2>&1) || true
  mkdir -p "$dir/input" "$dir/data" "$dir/compose"
  cp "$(dirname "$0")/targets/harbor/harbor.yml" "$dir/input/harbor.yml"
  docker run --rm -v "$dir/input:/input" -v "$dir/data:/data" -v "$dir/compose:/compose_location" \
    -v "$dir/compose/common/config:/config" -v /:/hostfs --privileged goharbor/prepare:v2.12.2 prepare >/dev/null
  sed -i 's/- 8090:8080/- 127.0.0.1:8090:8080/' "$dir/compose/docker-compose.yml"
  (cd "$dir/compose" && docker compose -p aeth-harbor up -d --quiet-pull >/dev/null)
  for _ in $(seq 1 90); do curl -sf http://127.0.0.1:8090/api/v2.0/health | grep -q '"status":"healthy"}$' && break; sleep 2; done
  echo "export AETHER_TEST_HARBOR=http://127.0.0.1:8090 AETHER_TEST_HARBOR_PASSWORD=Harbor12345"
}

up_mlflow() {
  # An MLflow 3.19 tracking server (CAP-INT-102) from PyPI in a virtualenv on this host, with a
  # SQLite backend and the artifact proxy (training runs upload through it), on 127.0.0.1:5055. Telemetry is off.
  local dir=/tmp/aeth-mlflow
  pkill -f "mlflow server --host 127.0.0.1 --port 5055" 2>/dev/null || true
  [ -x "$dir/venv/bin/mlflow" ] || { python3 -m venv "$dir/venv" && "$dir/venv/bin/pip" install -q mlflow==3.19.0; }
  mkdir -p "$dir/artifacts"
  MLFLOW_DISABLE_TELEMETRY=true DO_NOT_TRACK=1 nohup "$dir/venv/bin/mlflow" server --host 127.0.0.1 --port 5055 \
    --backend-store-uri "sqlite:///$dir/mlflow.db" --artifacts-destination "$dir/artifacts" --workers 1 >"$dir/server.log" 2>&1 &
  for _ in $(seq 1 60); do curl -sf http://127.0.0.1:5055/health >/dev/null && break; sleep 1; done
  echo "export AETHER_TEST_MLFLOW=http://127.0.0.1:5055"
}

up_velero_crds() {
  # Velero 1.17's CRDs (CAP-INT-100), generated by Velero's own installer, applied to the k3s
  # target with a "velero" namespace and a storage location. Pods cannot start in every test
  # environment, so this installs the API only; the provider tests drive the status themselves
  # unless AETHER_TEST_VELERO_LIVE is set (the CI kind job installs the real controller).
  local dir; dir=$(mktemp -d)
  docker exec aeth-k3s cat /etc/rancher/k3s/k3s.yaml >"$dir/kubeconfig"
  docker run --rm --network host -e KUBECONFIG=/w/kubeconfig -v "$dir:/w" velero/velero:v1.17.0 /velero install --crds-only --dry-run -o yaml >"$dir/crds.yaml"
  docker cp "$dir/crds.yaml" aeth-k3s:/tmp/velero-crds.yaml
  docker exec aeth-k3s kubectl apply -f /tmp/velero-crds.yaml >/dev/null
  docker exec aeth-k3s kubectl create namespace velero --dry-run=client -o yaml | docker exec -i aeth-k3s kubectl apply -f - >/dev/null
  rm -rf "$dir"
  echo "export AETHER_TEST_VELERO_CRDS=1"
}

up_crossplane_crds() {
  # Crossplane 2.0's CRDs (CAP-INT-018), copied from the crossplane image (which ships them in
  # /crds), applied to the k3s target. API only, like up_velero_crds.
  local dir cid; dir=$(mktemp -d)
  cid=$(docker create crossplane/crossplane:v2.0.2)
  docker cp "$cid:/crds" "$dir/" >/dev/null && docker rm "$cid" >/dev/null
  for f in "$dir"/crds/*.yaml; do docker cp "$f" aeth-k3s:/tmp/xp-crd.yaml && docker exec aeth-k3s kubectl apply --server-side -f /tmp/xp-crd.yaml >/dev/null; done
  rm -rf "$dir"
  echo "export AETHER_TEST_CROSSPLANE_CRDS=1"
}

up_tekton_crds() {
  # Tekton Pipelines 1.0's CRDs (CAP-INT-028) from its GitHub release, applied to the k3s
  # target. API only: the conversion webhook is dropped because no Tekton pod serves it here.
  local dir; dir=$(mktemp -d)
  curl -sSfL -o "$dir/release.yaml" https://github.com/tektoncd/pipeline/releases/download/v1.0.0/release.yaml
  python3 -c 'import sys,yaml
docs=[d for d in yaml.safe_load_all(open(sys.argv[1])) if d and d["kind"]=="CustomResourceDefinition"]
for d in docs: d["spec"].pop("conversion",None)
yaml.safe_dump_all(docs,open(sys.argv[2],"w"))' "$dir/release.yaml" "$dir/crds.yaml"
  docker cp "$dir/crds.yaml" aeth-k3s:/tmp/tekton-crds.yaml && docker exec aeth-k3s kubectl apply --server-side -f /tmp/tekton-crds.yaml >/dev/null
  rm -rf "$dir"
  echo "export AETHER_TEST_TEKTON_CRDS=1"
}

up_chaos_crds() {
  # Chaos Mesh 2.7 and Litmus chaos-operator CRDs (CAP-INT-096) from their GitHub repositories,
  # applied to the k3s target. API only, like up_velero_crds.
  local dir; dir=$(mktemp -d)
  curl -sSfL -o "$dir/chaosmesh.yaml" https://raw.githubusercontent.com/chaos-mesh/chaos-mesh/v2.7.2/manifests/crd.yaml
  curl -sSfL -o "$dir/litmus.yaml" https://raw.githubusercontent.com/litmuschaos/chaos-operator/3.12.0/deploy/chaos_crds.yaml
  for f in chaosmesh litmus; do docker cp "$dir/$f.yaml" aeth-k3s:/tmp/$f-crds.yaml && docker exec aeth-k3s kubectl apply --server-side -f /tmp/$f-crds.yaml >/dev/null; done
  rm -rf "$dir"
  mkdir -p "$DIR/litmus"
  curl -sSfL -o "$DIR/litmus/pod-delete.yaml" https://raw.githubusercontent.com/litmuschaos/chaos-charts/3.12.0/faults/kubernetes/pod-delete/fault.yaml
  echo "export AETHER_TEST_CHAOS_CRDS=1 AETHER_TEST_LITMUS_POD_DELETE=$DIR/litmus/pod-delete.yaml"
}

up_minio() {
  # MinIO (CAP-INT-059), release RELEASE.2025-04-22, from its image or else built from source, on 127.0.0.1:9190.
  # Used in CI; not run in AETHERION's development workspace.
  # Docker Hub no longer serves minio/minio (pull access denied), so MinIO's own registry on
  # quay.io comes first. If neither serves the image, say so and print nothing: the live MinIO
  # test then skips instead of the whole job stopping.
  docker rm -f aeth-minio >/dev/null 2>&1 || true
  local img="" tag=RELEASE.2025-04-22T22-12-26Z
  for cand in "quay.io/minio/minio:$tag" "docker.io/minio/minio:$tag"; do
    if docker pull -q "$cand" >/dev/null 2>&1; then img=$cand; break; fi
  done
  if [ -n "$img" ]; then
    docker run -d --name aeth-minio -p 127.0.0.1:9190:9000 -e MINIO_ROOT_USER=aethminio -e MINIO_ROOT_PASSWORD=aeth-minio-secret-1 \
      "$img" server /data >/dev/null
  else
    # No image is published any more: build the same release from its Go module source.
    local bin=/tmp/aeth-minio-bin
    if [ ! -x "$bin/minio" ]; then
      echo "minio: no image for $tag; building it from source (go install, a few minutes)" >&2
      GOBIN=$bin GOFLAGS=-mod=mod go install "github.com/minio/minio@$tag" >&2 || { echo "minio: build failed; MinIO live test will be skipped" >&2; return 0; }
    fi
    pkill -f "$bin/minio server" 2>/dev/null || true
    mkdir -p /tmp/aeth-minio-data
    MINIO_UPDATE=off MINIO_ROOT_USER=aethminio MINIO_ROOT_PASSWORD=aeth-minio-secret-1 nohup "$bin/minio" server --address 127.0.0.1:9190 --console-address 127.0.0.1:9191 /tmp/aeth-minio-data >/tmp/aeth-minio.log 2>&1 &
  fi
  for i in $(seq 1 60); do curl -sf http://127.0.0.1:9190/minio/health/ready >/dev/null && break; sleep 1; done
  echo "export AETHER_TEST_MINIO=http://127.0.0.1:9190 AETHER_TEST_MINIO_KEY=aethminio AETHER_TEST_MINIO_SECRET=aeth-minio-secret-1"
}

up_meshcentral() {
  # MeshCentral 1.3.3 (CAP-INT-043) from npm on this host, on https://127.0.0.1:4434 with its own
  # root CA (certificate name mesh.aeth.test), local accounts and no agents. One admin account.
  local dir=/tmp/aeth-meshcentral
  pkill -f "node node_modules/meshcentral" 2>/dev/null || true
  mkdir -p "$dir/meshcentral-data"
  [ -f "$dir/node_modules/meshcentral/package.json" ] || (cd "$dir" && npm install --no-audit --no-fund -s meshcentral@1.3.3)
  cat >"$dir/meshcentral-data/config.json" <<'JSON'
{"settings": {"cert": "mesh.aeth.test", "port": 4433, "redirPort": 0, "aliasPort": 4433, "selfUpdate": false, "noAgentUpdate": true, "plugins": {"enabled": false}},
 "domains": {"": {"title": "AETHERION test", "newAccounts": false}}}
JSON
  (cd "$dir" && node node_modules/meshcentral --createaccount aeth --pass 'Aeth-Mesh-Test-1' --email aeth@example.test --admin >/dev/null 2>&1 || true)
  (cd "$dir" && nohup node node_modules/meshcentral >"$dir/server.log" 2>&1 &)
  for _ in $(seq 1 60); do curl -sfk https://127.0.0.1:4434/ >/dev/null && break; sleep 1; done
  echo "export AETHER_TEST_MESHCENTRAL=https://127.0.0.1:4434 AETHER_TEST_MESHCENTRAL_CA=$dir/meshcentral-data/root-cert-public.crt AETHER_TEST_MESHCENTRAL_NAME=mesh.aeth.test AETHER_TEST_MESHCENTRAL_USER=aeth AETHER_TEST_MESHCENTRAL_PASSWORD=Aeth-Mesh-Test-1"
}

up_temporal() {
  # Temporal development server (in-memory), for the Temporal dispatch adapter (CAP-KRN-005).
  docker rm -f aeth-temporal >/dev/null 2>&1 || true
  docker run -d --name aeth-temporal -p 127.0.0.1:7233:7233 temporalio/temporal@sha256:6a61f3ebaed5f315cec908d140fc2837d2f81ff8bacd006cbbcb9ad7285ed1fa server start-dev --ip 0.0.0.0 --headless >/dev/null
  for _ in $(seq 1 30); do docker logs aeth-temporal 2>&1 | grep -q "Temporal Server" && break; sleep 1; done
  echo "export AETHER_TEST_TEMPORAL=127.0.0.1:7233"
}

up_woodpecker() {
  # Woodpecker CI 3 with the Gitea forge of "git" (127.0.0.1:3011) and a Docker agent, for
  # CAP-INT-029. Needs up_git first. Host networking so the server reaches Gitea's published
  # port; workflows in the test skip clone, so step containers need no forge access.
  local gitea=http://127.0.0.1:3011 tok
  tok=$(docker exec -u git aeth-gitea-a gitea admin user generate-access-token --username aeth --token-name "wp-$RANDOM" --scopes all --raw | tail -1)
  local app; app=$(curl -sf -X POST -H "Authorization: token $tok" -H 'Content-Type: application/json' "$gitea/api/v1/user/applications/oauth2" \
    -d '{"name":"woodpecker","redirect_uris":["http://127.0.0.1:8000/authorize"],"confidential_client":true}')
  local cid cs; cid=$(echo "$app" | python3 -c 'import json,sys;print(json.load(sys.stdin)["client_id"])'); cs=$(echo "$app" | python3 -c 'import json,sys;print(json.load(sys.stdin)["client_secret"])')
  docker rm -f aeth-woodpecker aeth-woodpecker-agent >/dev/null 2>&1 || true
  docker run -d --name aeth-woodpecker --network host -e WOODPECKER_HOST=http://127.0.0.1:8000 -e WOODPECKER_SERVER_ADDR=127.0.0.1:8000 \
    -e WOODPECKER_GRPC_ADDR=127.0.0.1:9010 -e WOODPECKER_GITEA=true -e WOODPECKER_GITEA_URL=$gitea -e WOODPECKER_GITEA_CLIENT="$cid" \
    -e WOODPECKER_GITEA_SECRET="$cs" -e WOODPECKER_AGENT_SECRET=aeth-agent-secret-0123456789 -e WOODPECKER_ADMIN=aeth -e WOODPECKER_OPEN=true \
    -e WOODPECKER_METRICS_SERVER_ADDR= woodpeckerci/woodpecker-server:v3 >/dev/null
  for _ in $(seq 1 30); do curl -sf http://127.0.0.1:8000/version >/dev/null && break; sleep 1; done
  docker run -d --name aeth-woodpecker-agent --network host -v /var/run/docker.sock:/var/run/docker.sock -e WOODPECKER_SERVER=127.0.0.1:9010 \
    -e WOODPECKER_AGENT_SECRET=aeth-agent-secret-0123456789 -e WOODPECKER_HEALTHCHECK_ADDR=127.0.0.1:3015 woodpeckerci/woodpecker-agent:v3 >/dev/null
  # Sign in once through the Gitea OAuth flow and mint a Woodpecker API token.
  local wtok; wtok=$(python3 -I "$(dirname "$0")/woodpecker-login.py" $gitea http://127.0.0.1:8000 aeth aeth-test-pw-1)
  echo "export AETHER_TEST_WOODPECKER=http://127.0.0.1:8000 AETHER_TEST_WOODPECKER_TOKEN=$wtok"
}

up_pg17() {
  # A PostgreSQL 17 server on 127.0.0.1:5433 as the target of version-upgrade migrations
  # (the CI database is PostgreSQL 16).
  docker rm -f aeth-pg17 >/dev/null 2>&1 || true
  docker run -d --name aeth-pg17 -p 127.0.0.1:5433:5432 -e POSTGRES_PASSWORD=aeth-test-pw postgres:17-alpine >/dev/null
  for _ in $(seq 1 30); do docker exec aeth-pg17 pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1 && break; sleep 1; done
  echo "export AETHER_TEST_PG17=127.0.0.1:5433 AETHER_TEST_PG17_PASSWORD=aeth-test-pw"
}

up_pglogical() {
  # Two PostgreSQL 17 servers for coexistence by logical replication: the source (wal_level=logical)
  # on 127.0.0.1:5446 and the target on 127.0.0.1:5447. The target reaches the source at the
  # source container's address, which is exported as AETHER_TEST_PGL_SRC_INTERNAL.
  docker rm -f aeth-pgl-src aeth-pgl-dst >/dev/null 2>&1 || true
  docker run -d --name aeth-pgl-src -p 127.0.0.1:5446:5432 -e POSTGRES_PASSWORD=aeth-test-pw postgres:17-alpine \
    -c wal_level=logical -c max_replication_slots=10 -c max_wal_senders=10 >/dev/null
  docker run -d --name aeth-pgl-dst -p 127.0.0.1:5447:5432 -e POSTGRES_PASSWORD=aeth-test-pw postgres:17-alpine >/dev/null
  for c in aeth-pgl-src aeth-pgl-dst; do
    for _ in $(seq 1 30); do docker exec "$c" pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1 && break; sleep 1; done
  done
  local ip; ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' aeth-pgl-src)
  echo "export AETHER_TEST_PGL_SRC=127.0.0.1:5446 AETHER_TEST_PGL_DST=127.0.0.1:5447 AETHER_TEST_PGL_PASSWORD=aeth-test-pw AETHER_TEST_PGL_SRC_INTERNAL=$ip:5432"
}

up_registry2() {
  # A second, empty registry on 127.0.0.1:5001 as the target of artifact repository migrations.
  docker rm -f aeth-registry2 >/dev/null 2>&1 || true
  docker run -d --name aeth-registry2 "${NET_ARGS[@]}" -e REGISTRY_HTTP_ADDR=127.0.0.1:5001 -e REGISTRY_STORAGE_DELETE_ENABLED=true registry:2 >/dev/null
  for _ in $(seq 1 30); do curl -sf http://127.0.0.1:5001/v2/ >/dev/null && break; sleep 1; done
  echo "export AETHER_TEST_REGISTRY2=http://127.0.0.1:5001"
}

up_git() {
  # Two Gitea 1.22 servers (source on 127.0.0.1:3011, target on 127.0.0.1:3012) for
  # source-control migrations; push-to-create is on so the target needs no pre-created repos.
  local env=""
  for n in a:3011 b:3012; do
    local name=${n%%:*} port=${n##*:}
    docker rm -f "aeth-gitea-$name" >/dev/null 2>&1 || true
    docker run -d --name "aeth-gitea-$name" -p "127.0.0.1:$port:3000" -e GITEA__security__INSTALL_LOCK=true -e GITEA__database__DB_TYPE=sqlite3 \
      -e GITEA__repository__ENABLE_PUSH_CREATE_USER=true -e GITEA__server__ROOT_URL="http://127.0.0.1:$port/" gitea/gitea:1.22 >/dev/null
    for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$port/api/v1/version" >/dev/null && break; sleep 1; done
    docker exec -u git "aeth-gitea-$name" gitea admin user create --username aeth --password aeth-test-pw-1 --email aeth@example.test --admin --must-change-password=false >/dev/null
    local tok; tok=$(docker exec -u git "aeth-gitea-$name" gitea admin user generate-access-token --username aeth --token-name aeth --scopes all --raw | tail -1)
    local up; up=$(echo "$name" | tr a-z A-Z)
    env="$env AETHER_TEST_GITEA_$up=http://127.0.0.1:$port AETHER_TEST_GITEA_${up}_TOKEN=$tok"
  done
  echo "export$env"
}

up_localstack() {
  # LocalStack 4.4 (EC2, STS and IAM emulation) on 127.0.0.1:4566 for the aws provider
  # (CAP-INF-004). It emulates the AWS APIs; it is not AWS.
  docker rm -f aeth-localstack >/dev/null 2>&1 || true
  docker run -d --name aeth-localstack -p 127.0.0.1:4566:4566 -e SERVICES=ec2,sts,iam -e LOCALSTACK_TELEMETRY=0 localstack/localstack:4.4 >/dev/null
  for _ in $(seq 1 90); do curl -sf http://127.0.0.1:4566/_localstack/health >/dev/null && break; sleep 2; done
  echo "export AETHER_TEST_LOCALSTACK=http://127.0.0.1:4566"
}

up_forgejo() {
  # Forgejo 11 (CAP-INT-026) on 127.0.0.1:3014 with an admin user and token. Used in CI; the
  # development workspace cannot reach codeberg.org.
  docker rm -f aeth-forgejo >/dev/null 2>&1 || true
  docker run -d --name aeth-forgejo -p 127.0.0.1:3014:3000 -e FORGEJO__security__INSTALL_LOCK=true -e FORGEJO__database__DB_TYPE=sqlite3 \
    -e FORGEJO__server__ROOT_URL=http://127.0.0.1:3014/ codeberg.org/forgejo/forgejo:11 >/dev/null
  for _ in $(seq 1 90); do curl -sf http://127.0.0.1:3014/api/v1/version >/dev/null && break; sleep 1; done
  docker exec -u git aeth-forgejo forgejo admin user create --username aeth --password aeth-test-pw-1 --email aeth@example.test --admin --must-change-password=false >/dev/null
  local tok; tok=$(docker exec -u git aeth-forgejo forgejo admin user generate-access-token --username aeth --token-name aeth --scopes all --raw | tail -1)
  echo "export AETHER_TEST_FORGEJO=http://127.0.0.1:3014 AETHER_TEST_FORGEJO_TOKEN=$tok"
}

up_grafana2() {
  # A second Grafana 11.3 on 127.0.0.1:3013 as the target of monitoring migrations.
  docker rm -f aeth-grafana2 >/dev/null 2>&1 || true
  docker run -d --name aeth-grafana2 "${NET_ARGS[@]}" -e GF_SECURITY_ADMIN_PASSWORD=aeth-test-pw -e GF_SERVER_HTTP_ADDR=127.0.0.1 -e GF_SERVER_HTTP_PORT=3013 \
    -e GF_ANALYTICS_REPORTING_ENABLED=false -e GF_ANALYTICS_CHECK_FOR_UPDATES=false grafana/grafana:11.3.0 >/dev/null
  for _ in $(seq 1 60); do curl -sf http://127.0.0.1:3013/api/health >/dev/null && break; sleep 1; done
  echo "export AETHER_TEST_GRAFANA2=http://127.0.0.1:3013"
}

up_ipmi() {
  # OpenIPMI's BMC simulator (ipmi_sim) on 127.0.0.1:9623/udp, IPMI 2.0 LAN, driving a simulated
  # host whose power state and boot device are kept by scripts/targets/ipmi/chassis.sh.
  # Needs the openipmi package (apt-get install openipmi ipmitool).
  command -v ipmi_sim >/dev/null || { echo "ipmi_sim not installed (apt-get install openipmi)" >&2; return 1; }
  pkill -f 'ipmi_sim -c /tmp/aeth-ipmi/lan.conf' 2>/dev/null || true
  mkdir -p /tmp/aeth-ipmi && rm -f /tmp/aeth-ipmi/power /tmp/aeth-ipmi/boot
  cat > /tmp/aeth-ipmi/lan.conf <<CONF
name "aeth-bmc"
set_working_mc 0x20
  startlan 1
    addr 127.0.0.1 9623
    priv_limit admin
    allowed_auths_callback md5
    allowed_auths_user md5
    allowed_auths_operator md5
    allowed_auths_admin md5
    guid a123456789abcdefa123456789abcdef
  endlan
  chassis_control "$ROOT/scripts/targets/ipmi/chassis.sh"
  user 2 true "operator" "aeth-ipmi-pw" operator 10 md5
CONF
  (AETH_IPMI_STATE=/tmp/aeth-ipmi nohup ipmi_sim -c /tmp/aeth-ipmi/lan.conf -f "$ROOT/scripts/targets/ipmi/sim.emu" -n -s /tmp/aeth-ipmi/state \
    > /tmp/aeth-ipmi/sim.log 2>&1 &)
  sleep 1
  echo "export AETHER_TEST_IPMI=127.0.0.1:9623 AETHER_TEST_IPMI_PASSWORD=aeth-ipmi-pw AETHER_TEST_IPMI_STATE=/tmp/aeth-ipmi"
}

up_docs() {
  # The documentation tools image (deploy/images/docs-tools) that sandboxed documentation builds
  # run in. Tests use the local Docker engine as the build host.
  docker build -q -t aetherion/docs-tools:test "$ROOT/deploy/images/docs-tools" >/dev/null
  echo "export AETHER_TEST_DOCS_IMAGE=aetherion/docs-tools:test AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock"
}

up_toolchains() {
  # The toolchain image (deploy/images/toolchains) that sandboxed compile-and-test builds run in.
  docker build -q -t aetherion/toolchains:test "$ROOT/deploy/images/toolchains" >/dev/null
  echo "export AETHER_TEST_TOOLCHAIN_IMAGE=aetherion/toolchains:test AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock"
}

up_analytics() {
  # The analytics image (deploy/images/analytics: DuckDB, PyArrow, openpyxl) for sandboxed analyses.
  docker build -q -t aetherion/analytics:test "$ROOT/deploy/images/analytics" >/dev/null
  echo "export AETHER_TEST_ANALYTICS_IMAGE=aetherion/analytics:test AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock"
}

up_pgrepl() {
  # PostgreSQL 17 streaming replication for failover tests: a primary on 127.0.0.1:5440 and a
  # hot standby on 127.0.0.1:5461 seeded with pg_basebackup -R. Password: aeth-test-pw.
  docker rm -f aeth-pg-primary aeth-pg-standby >/dev/null 2>&1 || true
  docker run -d --name aeth-pg-primary "${NET_ARGS[@]}" -e POSTGRES_PASSWORD=aeth-test-pw postgres:17-alpine \
    -c port=5440 -c listen_addresses=127.0.0.1 -c wal_level=replica -c max_wal_senders=10 -c wal_keep_size=256MB >/dev/null
  for _ in $(seq 1 60); do docker exec aeth-pg-primary pg_isready -q -h 127.0.0.1 -p 5440 2>/dev/null && break; sleep 1; done
  docker exec aeth-pg-primary sh -c 'echo "host replication all 127.0.0.1/32 scram-sha-256" >> "$PGDATA/pg_hba.conf"' >/dev/null
  docker exec -u postgres aeth-pg-primary psql -q -h 127.0.0.1 -p 5440 -c 'SELECT pg_reload_conf()' >/dev/null
  pgrepl_standby aeth-pg-standby 5441 5440
  echo "export AETHER_TEST_PGREPL_PRIMARY=127.0.0.1:5440 AETHER_TEST_PGREPL_STANDBY=127.0.0.1:5461 AETHER_TEST_PGREPL_PASSWORD=aeth-test-pw"
}

pgrepl_standby() {
  # pgrepl_standby NAME PORT PRIMARY_PORT: a hot standby of the server on PRIMARY_PORT.
  docker rm -f "$1" >/dev/null 2>&1 || true
  docker run -d --name "$1" "${NET_ARGS[@]}" --user postgres -e PGPASSWORD=aeth-test-pw --entrypoint sh postgres:17-alpine -c \
    "pg_basebackup -h 127.0.0.1 -p $3 -U postgres -D /tmp/pgdata -R -X stream -c fast && chmod 700 /tmp/pgdata && \
     exec postgres -D /tmp/pgdata -c port=$2 -c listen_addresses=127.0.0.1 -c hot_standby=on" >/dev/null
  for _ in $(seq 1 60); do docker exec "$1" pg_isready -q -h 127.0.0.1 -p "$2" 2>/dev/null && break; sleep 1; done
}

up_lb() {
  # HAProxy 3.0 balancing two tiny HTTP servers (each answers with its name) plus a third,
  # unused server for add/remove tests. Frontend on 127.0.0.1:18480, Runtime API on 127.0.0.1:19999.
  docker rm -f aeth-lb aeth-lb-s1 aeth-lb-s2 aeth-lb-s3 >/dev/null 2>&1 || true
  docker network create aeth-lb >/dev/null 2>&1 || true
  for s in s1 s2 s3; do
    docker run -d --name "aeth-lb-$s" --network aeth-lb alpine:3.20 sh -c \
      "while true; do printf 'HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n$s' | nc -l -p 8080 >/dev/null; done" >/dev/null
  done
  docker run -d --name aeth-lb --network aeth-lb -p 127.0.0.1:18480:8480 -p 127.0.0.1:19999:9999 \
    -v "$ROOT/scripts/targets/haproxy:/usr/local/etc/haproxy:ro" haproxy:3.0-alpine >/dev/null
  for _ in $(seq 1 30); do curl -sf -m 2 http://127.0.0.1:18480/ >/dev/null && break; sleep 1; done
  local s3; s3=$(docker inspect -f '{{(index .NetworkSettings.Networks "aeth-lb").IPAddress}}' aeth-lb-s3)
  echo "export AETHER_TEST_HAPROXY_ADDR=127.0.0.1:19999 AETHER_TEST_HAPROXY_FRONTEND=http://127.0.0.1:18480 AETHER_TEST_HAPROXY_SPARE=$s3:8080"
}

up_firewall() {
  # An Ubuntu host with nftables and OpenSSH on port 2227 (on the container address) plus a TCP listener on 28080, for the
  # nftables provider. It runs in its own network namespace with NET_ADMIN, never the host's, so
  # policies change only the container's firewall.
  mkdir -p "$DIR/ssh"
  [ -s "$DIR/ssh/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -f "$DIR/ssh/id_ed25519"
  docker rm -f aeth-fw >/dev/null 2>&1 || true
  docker build -q -t aetherion/firewall-host:test "$(dirname "$0")/targets/firewall-host" >/dev/null
  docker run -d --name aeth-fw --cap-add NET_ADMIN \
    -e PUBLIC_KEY="$(cat "$DIR/ssh/id_ed25519.pub")" aetherion/firewall-host:test >/dev/null
  # Tests reach the container's own address: through published ports, docker-proxy would
  # accept connections that the container's firewall drops.
  local ip; ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' aeth-fw)
  for _ in $(seq 1 60); do nc -z "$ip" 2227 2>/dev/null && break; sleep 1; done
  docker exec aeth-fw cat /etc/ssh/ssh_host_ed25519_key.pub >"$DIR/ssh/firewall_host_key.pub"
  echo "export AETHER_TEST_FIREWALL_ADDR=$ip:2227 AETHER_TEST_FIREWALL_HOST_KEY=$DIR/ssh/firewall_host_key.pub AETHER_TEST_SSH_CLIENT_KEY=$DIR/ssh/id_ed25519"
}

up_pgbackrest() {
  # PostgreSQL 16 archiving into a pgBackRest repository, reached over OpenSSH on 127.0.0.1:2224 by a
  # user that may only run pgbackrest as postgres. Uses the same fresh client key as the other SSH targets.
  mkdir -p "$DIR/ssh"
  [ -s "$DIR/ssh/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -f "$DIR/ssh/id_ed25519"
  docker rm -f aeth-pg-host >/dev/null 2>&1 || true
  docker build -q -t aetherion/pg-host:test "$(dirname "$0")/targets/pg-host" >/dev/null
  docker run -d --name aeth-pg-host "${NET_ARGS[@]}" -e PUBLIC_KEY="$(cat "$DIR/ssh/id_ed25519.pub")" aetherion/pg-host:test >/dev/null
  for _ in $(seq 1 90); do nc -z 127.0.0.1 2224 2>/dev/null && break; sleep 1; done
  docker exec aeth-pg-host cat /etc/ssh/ssh_host_ed25519_key.pub >"$DIR/ssh/pg_host_key.pub"
  echo "export AETHER_TEST_PGBACKREST_ADDR=127.0.0.1:2224 AETHER_TEST_PGBACKREST_HOST_KEY=$DIR/ssh/pg_host_key.pub AETHER_TEST_SSH_CLIENT_KEY=$DIR/ssh/id_ed25519"
}

chart_images() {
  # Loads the locally built images (scripts/compose-smoke.sh or docker build) and PostgreSQL into
  # the k3s node, so the Helm chart test runs without a registry for application images.
  docker image inspect aetherion/aetherd:dev aetherion/aeth-worker:dev >/dev/null
  docker image inspect postgres:17-alpine >/dev/null 2>&1 || docker pull -q postgres:17-alpine >/dev/null
  # k3s's own pause, storage and DNS images, for nodes that cannot pull from Docker Hub themselves.
  local sys="rancher/mirrored-pause:3.6 rancher/mirrored-library-busybox:1.36.1 rancher/local-path-provisioner:v0.0.30 rancher/mirrored-coredns-coredns:1.12.0"
  for i in $sys; do docker image inspect "$i" >/dev/null 2>&1 || docker pull -q "$i" >/dev/null; done
  # shellcheck disable=SC2086
  docker save --platform linux/amd64 aetherion/aetherd:dev aetherion/aeth-worker:dev postgres:17-alpine $sys | docker exec -i aeth-k3s ctr -n k8s.io images import - >/dev/null
  echo "export AETHER_TEST_CHART_IMAGES=dev"
}

up_dns() {
  # PowerDNS Authoritative (SQLite backend) with its API on 127.0.0.1:8091 and DNS on 127.0.0.1:5354.
  docker rm -f aeth-pdns >/dev/null 2>&1 || true
  docker run -d --name aeth-pdns "${NET_ARGS[@]}" -e PDNS_AUTH_API_KEY=aeth-pdns-key powerdns/pdns-auth-49:4.9.4 \
    --local-address=127.0.0.1 --local-port=5354 --webserver-address=127.0.0.1 --webserver-port=8091 --webserver-allow-from=127.0.0.0/8 >/dev/null
  for _ in $(seq 1 60); do curl -sf -H 'X-API-Key: aeth-pdns-key' http://127.0.0.1:8091/api/v1/servers/localhost >/dev/null 2>&1 && break; sleep 1; done
  echo "export AETHER_TEST_PDNS=http://127.0.0.1:8091 AETHER_TEST_PDNS_KEY=aeth-pdns-key AETHER_TEST_PDNS_DNS=127.0.0.1:5354"
  up_dns_source
}

up_dns_source() {
  # A second PowerDNS that plays the old DNS server in zone migrations: API on 127.0.0.1:8092,
  # DNS on 127.0.0.1:5355, zone transfers (AXFR) allowed from 127.0.0.0/8.
  docker rm -f aeth-pdns-src >/dev/null 2>&1 || true
  docker run -d --name aeth-pdns-src "${NET_ARGS[@]}" -e PDNS_AUTH_API_KEY=aeth-pdns-src-key powerdns/pdns-auth-49:4.9.4 \
    --local-address=127.0.0.1 --local-port=5355 --webserver-address=127.0.0.1 --webserver-port=8092 --webserver-allow-from=127.0.0.0/8 \
    --disable-axfr=no --allow-axfr-ips=127.0.0.0/8 >/dev/null
  for _ in $(seq 1 60); do curl -sf -H 'X-API-Key: aeth-pdns-src-key' http://127.0.0.1:8092/api/v1/servers/localhost >/dev/null 2>&1 && break; sleep 1; done
  echo "export AETHER_TEST_PDNS_SRC=http://127.0.0.1:8092 AETHER_TEST_PDNS_SRC_KEY=aeth-pdns-src-key AETHER_TEST_PDNS_SRC_DNS=127.0.0.1:5355"
}

up_delivery() {
  # Jenkins (CI) and Apache Pulsar on 127.0.0.1 (host network). Jenkins gets an admin user with a
  # fixed API token created by an init script; the setup wizard is skipped.
  docker rm -f aeth-jenkins aeth-pulsar >/dev/null 2>&1 || true
  mkdir -p "$DIR/jenkins"
  JENKINS_TOKEN=11a3e7c9d1f04b2a8c6e5d7f9a1b3c5d7e
  cat > "$DIR/jenkins/security.groovy" <<GROOVY
import jenkins.model.Jenkins
import hudson.security.*
import jenkins.security.ApiTokenProperty
def j = Jenkins.get()
def realm = new HudsonPrivateSecurityRealm(false)
def u = realm.createAccount("aeth", "aeth-test-pw")
j.setSecurityRealm(realm)
def s = new FullControlOnceLoggedInAuthorizationStrategy()
s.setAllowAnonymousRead(false)
j.setAuthorizationStrategy(s)
j.setNumExecutors(2)
u.getProperty(ApiTokenProperty.class).tokenStore.addFixedNewToken("aetherion", "$JENKINS_TOKEN", java.time.LocalDate.now().plusDays(30))
u.save()
j.save()
GROOVY
  docker run -d --name aeth-jenkins "${NET_ARGS[@]}" -e JAVA_OPTS="-Djenkins.install.runSetupWizard=false" \
    -e JENKINS_OPTS="--httpPort=8089 --httpListenAddress=127.0.0.1" -v "$DIR/jenkins/security.groovy:/usr/share/jenkins/ref/init.groovy.d/security.groovy:ro" \
    jenkins/jenkins:lts-jdk21 >/dev/null
  docker run -d --name aeth-pulsar "${NET_ARGS[@]}" -e webServicePort=8086 -e brokerServicePort=6650 -e PULSAR_MEM="-Xms512m -Xmx512m -XX:MaxDirectMemorySize=512m" \
    apachepulsar/pulsar:4.0.1 bash -c "bin/apply-config-from-env.py conf/standalone.conf && exec bin/pulsar standalone -nfw -nss" >/dev/null
  for _ in $(seq 1 180); do curl -sf -u "aeth:$JENKINS_TOKEN" http://127.0.0.1:8089/api/json >/dev/null 2>&1 && break; sleep 1; done
  for _ in $(seq 1 180); do curl -sf http://127.0.0.1:8086/admin/v2/clusters >/dev/null 2>&1 && break; sleep 1; done
  echo "export AETHER_TEST_JENKINS=http://127.0.0.1:8089 AETHER_TEST_JENKINS_USER=aeth AETHER_TEST_JENKINS_TOKEN=$JENKINS_TOKEN"
  echo "export AETHER_TEST_PULSAR=http://127.0.0.1:8086"
}

# Developer workspaces: the OpenVSCode Server image, the helper image, and a forwarder image
# built from the local aeth-worker binary (the published worker image works the same way).
up_workspaces() {
  for img in gitpod/openvscode-server:1.96.4 codercom/code-server:4.96.4 theiacloud/theia-cloud-demo:latest alpine:3.20 rancher/mirrored-library-busybox:1.36.1; do docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null; done
  local d
  d=$(mktemp -d)
  (cd "$ROOT" && CGO_ENABLED=0 go build -trimpath -o "$d/aeth-worker" ./cmd/aeth-worker)
  printf 'FROM gcr.io/distroless/static-debian12:nonroot\nCOPY aeth-worker /usr/local/bin/aeth-worker\nUSER nonroot:nonroot\nENTRYPOINT ["/usr/local/bin/aeth-worker"]\n' > "$d/Dockerfile"
  docker build -q -t aetherion/aeth-worker:ws-test "$d" >/dev/null
  rm -rf "$d"
  docker build -q -t aetherion/workspace-ssh:dev "$ROOT/deploy/images/workspace-ssh" >/dev/null
  echo "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock AETHER_TEST_WS_FORWARDER_IMAGE=aetherion/aeth-worker:ws-test AETHER_TEST_CODE_SERVER_IMAGE=codercom/code-server:4.96.4 AETHER_TEST_WS_SSH_IMAGE=aetherion/workspace-ssh:dev AETHER_TEST_THEIA_IMAGE=theiacloud/theia-cloud-demo:latest"
}

# Infrastructure, security and monitoring targets: the DMTF Redfish mockup server (a BMC
# stand-in), OpenFGA and Zabbix.
up_infra() {
  docker rm -f aeth-redfish >/dev/null 2>&1 || true
  docker run -d --name aeth-redfish "${NET_ARGS[@]}" --entrypoint python dmtf/redfish-mockup-server:latest \
    /usr/src/app/redfishMockupServer.py -H 127.0.0.1 -p 8008 >/dev/null
  for _ in $(seq 1 30); do curl -sf http://127.0.0.1:8008/redfish/v1/ >/dev/null 2>&1 && break; sleep 1; done
  echo "export AETHER_TEST_REDFISH=http://127.0.0.1:8008"
  # OpenFGA with a pre-shared key (in-memory datastore).
  docker rm -f aeth-openfga >/dev/null 2>&1 || true
  docker run -d --name aeth-openfga "${NET_ARGS[@]}" openfga/openfga:v1.23.1 run --http-addr 127.0.0.1:8095 --grpc-addr 127.0.0.1:8096 \
    --playground-enabled=false --metrics-enabled=false --authn-method preshared --authn-preshared-keys aeth-fga-key >/dev/null
  for _ in $(seq 1 30); do curl -sf http://127.0.0.1:8095/healthz >/dev/null 2>&1 && break; sleep 1; done
  echo "export AETHER_TEST_OPENFGA=http://127.0.0.1:8095 AETHER_TEST_OPENFGA_KEY=aeth-fga-key"
  up_zabbix
  up_nagios
}

# Nagios Core 4.5 with the JSON CGIs and external commands enabled.
up_nagios() {
  docker rm -f aeth-nagios >/dev/null 2>&1 || true
  docker run -d --name aeth-nagios -p 127.0.0.1:8099:80 -e NAGIOSADMIN_USER=nagiosadmin -e NAGIOSADMIN_PASS=aeth-nagios jasonrivers/nagios:latest >/dev/null
  for _ in $(seq 1 60); do curl -sf -u nagiosadmin:aeth-nagios "http://127.0.0.1:8099/nagios/cgi-bin/statusjson.cgi?query=programstatus" >/dev/null 2>&1 && break; sleep 1; done
  echo "export AETHER_TEST_NAGIOS=http://127.0.0.1:8099/nagios AETHER_TEST_NAGIOS_PASSWORD=aeth-nagios"
}

# Zabbix 7.0: its own PostgreSQL, the server, and the web frontend (which serves the API).
# The frontend runs on the bridge network because its nginx always binds 8080.
up_zabbix() {
  local z=http://127.0.0.1:8097/api_jsonrpc.php env=(-e POSTGRES_USER=zabbix -e POSTGRES_PASSWORD=zabbix -e POSTGRES_DB=zabbix -e DB_SERVER_PORT=5434)
  docker rm -f aeth-zabbix-web aeth-zabbix aeth-zbx-db aeth-vault aeth-nagios >/dev/null 2>&1 || true
  docker run -d --name aeth-zbx-db "${NET_ARGS[@]}" "${env[@]}" -e PGPORT=5434 postgres:17-alpine -c "listen_addresses=127.0.0.1,172.17.0.1" >/dev/null
  sleep 5
  docker run -d --name aeth-zabbix "${NET_ARGS[@]}" "${env[@]}" -e DB_SERVER_HOST=127.0.0.1 zabbix/zabbix-server-pgsql:alpine-7.0-latest >/dev/null
  sleep 20
  docker run -d --name aeth-zabbix-web -p 127.0.0.1:8097:8080 "${env[@]}" -e DB_SERVER_HOST=172.17.0.1 -e ZBX_SERVER_HOST=172.17.0.1 -e PHP_TZ=UTC \
    zabbix/zabbix-web-nginx-pgsql:alpine-7.0-latest >/dev/null
  rpc() { curl -s -X POST -H 'Content-Type: application/json-rpc' ${2:+-H "Authorization: Bearer $2"} -d "$1" "$z"; }
  for _ in $(seq 1 60); do rpc '{"jsonrpc":"2.0","method":"apiinfo.version","params":{},"id":1}' | grep -q result && break; sleep 2; done
  local sess tid
  sess=$(rpc '{"jsonrpc":"2.0","method":"user.login","params":{"username":"Admin","password":"zabbix"},"id":1}' | sed -E 's/.*"result":"([0-9a-f]+)".*/\1/')
  tid=$(rpc '{"jsonrpc":"2.0","method":"token.create","params":{"name":"aeth-test-'"$(date +%s)"'","userid":"1"},"id":1}' "$sess" | sed -E 's/.*"tokenids":\["([0-9]+)"\].*/\1/')
  rpc '{"jsonrpc":"2.0","method":"token.generate","params":["'"$tid"'"],"id":1}' "$sess" | sed -E 's/.*"token":"([0-9a-f]+)".*/\1/' >"$DIR/zabbix-token"
  echo "export AETHER_TEST_ZABBIX=http://127.0.0.1:8097 AETHER_TEST_ZABBIX_TOKEN=$DIR/zabbix-token"
}

# Vault (dev mode) with the Transit engine: the customer-managed key service for BYOK tests.
# Any Transit-compatible service works the same way (OpenBao exposes the same API).
# setup_pki mounts a PKI engine with a root CA and a role for the certificate lifecycle
# provider (CAP-INF-013); dev-mode Vault already has a KV v2 engine at secret/.
setup_pki() {
  local v="curl -sf -H X-Vault-Token:aeth-vault-root"
  $v -X POST -d '{"type":"pki","config":{"max_lease_ttl":"87600h"}}' http://127.0.0.1:8200/v1/sys/mounts/pki >/dev/null || true
  $v -X POST -d '{"common_name":"AETHERION Test Root CA","ttl":"87600h","issuer_name":"test-root"}' http://127.0.0.1:8200/v1/pki/root/generate/internal >/dev/null
  $v -X POST -d '{"allowed_domains":["example.test"],"allow_subdomains":true,"max_ttl":"720h","key_type":"ec","key_bits":256}' http://127.0.0.1:8200/v1/pki/roles/services >/dev/null
}

up_kms() {
  docker rm -f aeth-vault >/dev/null 2>&1 || true
  docker run -d --name aeth-vault --cap-add IPC_LOCK -p 127.0.0.1:8200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=aeth-vault-root \
    -e VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200 hashicorp/vault:1.18 >/dev/null
  for _ in $(seq 1 30); do curl -sf http://127.0.0.1:8200/v1/sys/health >/dev/null 2>&1 && break; sleep 1; done
  curl -sf -H "X-Vault-Token: aeth-vault-root" -X POST -d '{"type":"transit"}' http://127.0.0.1:8200/v1/sys/mounts/transit >/dev/null
  setup_pki
  echo "export AETHER_TEST_TRANSIT=http://127.0.0.1:8200 AETHER_TEST_TRANSIT_TOKEN=aeth-vault-root"
}

case "${1:-up}" in
  up) up_k3s; up_sshd; up_data; up_observability; up_delivery; up_ansible; up_dns; up_pgbackrest; up_workspaces; up_infra; up_kms; up_firewall; up_lb; up_prometheus; up_pg17; up_pgvector; up_registry2; up_git; up_grafana2 ;;
  infra) up_infra ;;
  kms) up_kms ;;
  pki) setup_pki ;;
  firewall) up_firewall ;;
  lb) up_lb ;;
  prometheus) up_prometheus ;;
  pg17) up_pg17 ;;
  pglogical) up_pglogical ;;
  pgvector) up_pgvector ;;
  oracle) up_oracle ;;
  temporal) up_temporal ;;
  libvirt) up_libvirt ;;
  perf) up_perf ;;
  nfs) up_nfs ;;
  harbor) up_harbor ;;
  mlflow) up_mlflow ;;
  meshcentral) up_meshcentral ;;
  minio) up_minio ;;
  forgejo) up_forgejo ;;
  localstack) up_localstack ;;
  velero-crds) up_velero_crds ;;
  crossplane-crds) up_crossplane_crds ;;
  tekton-crds) up_tekton_crds ;;
  chaos-crds) up_chaos_crds ;;
  woodpecker) up_woodpecker ;;
  registry2) up_registry2 ;;
  git) up_git ;;
  grafana2) up_grafana2 ;;
  ipmi) up_ipmi ;;
  docs) up_docs ;;
  toolchains) up_toolchains ;;
  analytics) up_analytics ;;
  pgrepl) up_pgrepl ;;
  pgrepl-reseed) pgrepl_standby "$2" "$3" "$4" ;;  # NAME PORT PRIMARY_PORT: re-seed a server as a standby
  workspaces) up_workspaces ;;
  pgbackrest) up_pgbackrest ;;
  chart-images) chart_images ;;
  ansible) up_ansible ;;
  dns) up_dns ;;
  dns-source) up_dns_source ;;
  delivery) up_delivery ;;
  observability) up_observability ;;
  data) up_data ;;
  k3s) up_k3s ;;
  sshd) up_sshd ;;
  down) pkill -f /tmp/aeth-minio-bin/minio 2>/dev/null || true; docker rm -f aeth-k3s aeth-sshd aeth-mysql aeth-valkey aeth-mongo aeth-redpanda aeth-kafka aeth-rabbitmq aeth-clickhouse aeth-s3 aeth-mssql aeth-webdav aeth-smb aeth-nats aeth-registry aeth-jaeger aeth-grafana aeth-loki aeth-alertmanager aeth-tempo aeth-jenkins aeth-pulsar aeth-ansible-host aeth-pdns aeth-pdns-src aeth-pg-host aeth-redfish aeth-openfga aeth-zabbix-web aeth-zabbix aeth-zbx-db aeth-fw aeth-lb aeth-lb-s1 aeth-lb-s2 aeth-lb-s3 aeth-prometheus aeth-pg17 aeth-pgl-src aeth-pgl-dst aeth-registry2 aeth-gitea-a aeth-gitea-b aeth-grafana2 aeth-pg-primary aeth-pg-standby aeth-oracle aeth-temporal aeth-woodpecker aeth-woodpecker-agent aeth-libvirt aeth-libvirt-b aeth-nfs aeth-minio aeth-forgejo aeth-localstack >/dev/null 2>&1 || true
    (cd /tmp/aeth-harbor/compose 2>/dev/null && docker compose -p aeth-harbor down -v >/dev/null 2>&1) || true ;;
  *) echo "usage: $0 up|k3s|sshd|data|observability|delivery|ansible|dns|pgbackrest|workspaces|infra|chart-images|libvirt|perf|nfs|harbor|mlflow|meshcentral|minio|forgejo|localstack|velero-crds|crossplane-crds|tekton-crds|chaos-crds|down" >&2; exit 2 ;;
esac
