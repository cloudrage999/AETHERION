#!/usr/bin/env bash
# Installs real Velero (with SeaweedFS as S3 storage), Crossplane, Tekton Pipelines, Chaos Mesh
# and the Litmus chaos operator into a kind cluster, then prints the environment the provider
# tests read (AETHER_TEST_K8S_* and the *_LIVE flags). Used by the "operators" CI job; it needs
# kind, kubectl and helm on PATH and a kind cluster in the current kubeconfig. Pods run here,
# unlike the k3s target of scripts/test-targets.sh, so the controllers are real.
set -euo pipefail

VELERO_VERSION=v1.17.0
VELERO_AWS_PLUGIN=v1.13.0
CROSSPLANE_CHART=2.0.2
TEKTON_VERSION=v1.0.0
CHAOS_MESH_CHART=2.7.2
LITMUS_VERSION=3.12.0
DIR=${AETHER_KIND_DIR:-/tmp/aeth-kind}
mkdir -p "$DIR"

log() { echo "kind-operators: $*" >&2; }

# Test identity: a service account bound to cluster-admin, with a short-lived token.
log "service account"
kubectl create namespace aeth-test --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n aeth-test create serviceaccount aeth-test --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create clusterrolebinding aeth-test --clusterrole=cluster-admin --serviceaccount=aeth-test:aeth-test --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n aeth-test create token aeth-test --duration=4h >"$DIR/token"
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d >"$DIR/ca.crt"
server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')

# SeaweedFS as the S3-compatible store for Velero, inside the cluster.
log "seaweedfs"
kubectl create namespace velero --dry-run=client -o yaml | kubectl apply -f - >/dev/null
cat >"$DIR/s3.json" <<'JSON'
{"identities":[{"name":"velero","credentials":[{"accessKey":"velero","secretKey":"velero-test-secret"}],"actions":["Admin","Read","Write","List","Tagging"]}]}
JSON
kubectl -n velero create secret generic seaweed-s3 --from-file=s3.json="$DIR/s3.json" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl apply -f - >/dev/null <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata: {name: seaweedfs, namespace: velero}
spec:
  replicas: 1
  selector: {matchLabels: {app: seaweedfs}}
  template:
    metadata: {labels: {app: seaweedfs}}
    spec:
      containers:
        - name: seaweedfs
          image: chrislusf/seaweedfs@sha256:ac75168c58bd25cb9a01ae7e41647373c53a20894ed5696f3aa2d17f12a29e6f
          args: ["server", "-s3", "-s3.config=/etc/s3/s3.json", "-dir=/data"]
          ports: [{containerPort: 8333}]
          volumeMounts: [{name: cfg, mountPath: /etc/s3}, {name: data, mountPath: /data}]
          readinessProbe: {tcpSocket: {port: 8333}, periodSeconds: 3}
      volumes:
        - {name: cfg, secret: {secretName: seaweed-s3}}
        - {name: data, emptyDir: {}}
---
apiVersion: v1
kind: Service
metadata: {name: seaweedfs, namespace: velero}
spec:
  selector: {app: seaweedfs}
  ports: [{port: 8333, targetPort: 8333}]
YAML
kubectl -n velero rollout status deploy/seaweedfs --timeout=300s >&2
kubectl -n velero run mkbucket --rm -i --restart=Never --image=amazon/aws-cli:2.27.0 \
  --env=AWS_ACCESS_KEY_ID=velero --env=AWS_SECRET_ACCESS_KEY=velero-test-secret --env=AWS_DEFAULT_REGION=us-east-1 \
  -- --endpoint-url http://seaweedfs.velero:8333 s3 mb s3://velero >&2 || log "bucket may already exist"

log "velero $VELERO_VERSION"
curl -sSfL "https://github.com/vmware-tanzu/velero/releases/download/$VELERO_VERSION/velero-$VELERO_VERSION-linux-amd64.tar.gz" | tar -xz -C "$DIR"
printf '[default]\naws_access_key_id=velero\naws_secret_access_key=velero-test-secret\n' >"$DIR/velero-credentials"
"$DIR/velero-$VELERO_VERSION-linux-amd64/velero" install --provider aws --plugins "velero/velero-plugin-for-aws:$VELERO_AWS_PLUGIN" \
  --image "velero/velero:$VELERO_VERSION" --bucket velero --secret-file "$DIR/velero-credentials" --use-volume-snapshots=false \
  --backup-location-config region=us-east-1,s3ForcePathStyle=true,s3Url=http://seaweedfs.velero:8333 --wait >&2

log "crossplane $CROSSPLANE_CHART"
helm repo add crossplane-stable https://charts.crossplane.io/stable >/dev/null
helm upgrade --install crossplane crossplane-stable/crossplane --version "$CROSSPLANE_CHART" -n crossplane-system --create-namespace --wait --timeout 10m >&2

log "tekton $TEKTON_VERSION"
kubectl apply --server-side -f "https://github.com/tektoncd/pipeline/releases/download/$TEKTON_VERSION/release.yaml" >/dev/null
kubectl -n tekton-pipelines rollout status deploy/tekton-pipelines-controller --timeout=300s >&2
kubectl -n tekton-pipelines rollout status deploy/tekton-pipelines-webhook --timeout=300s >&2

log "chaos mesh $CHAOS_MESH_CHART"
helm repo add chaos-mesh https://charts.chaos-mesh.org >/dev/null
helm upgrade --install chaos-mesh chaos-mesh/chaos-mesh --version "$CHAOS_MESH_CHART" -n chaos-mesh --create-namespace \
  --set chaosDaemon.runtime=containerd --set chaosDaemon.socketPath=/run/containerd/containerd.sock \
  --set dashboard.create=false --wait --timeout 10m >&2

log "litmus chaos operator $LITMUS_VERSION"
curl -sSfL -o "$DIR/litmus-crds.yaml" "https://raw.githubusercontent.com/litmuschaos/chaos-operator/$LITMUS_VERSION/deploy/chaos_crds.yaml"
curl -sSfL -o "$DIR/litmus-rbac.yaml" "https://raw.githubusercontent.com/litmuschaos/chaos-operator/$LITMUS_VERSION/deploy/rbac.yaml"
curl -sSfL -o "$DIR/litmus-operator.yaml" "https://raw.githubusercontent.com/litmuschaos/chaos-operator/$LITMUS_VERSION/deploy/operator.yaml"
kubectl apply --server-side -f "$DIR/litmus-crds.yaml" >/dev/null
kubectl create namespace litmus --dry-run=client -o yaml | kubectl apply -f - >/dev/null
# The release manifests point at the moving :ci images; pin the operator and the runner it starts
# to the release the CRDs come from.
sed -i "s#litmuschaos/chaos-operator:ci#litmuschaos/chaos-operator:$LITMUS_VERSION#; s#litmuschaos/chaos-runner:ci#litmuschaos/chaos-runner:$LITMUS_VERSION#" "$DIR/litmus-operator.yaml"
kubectl apply -f "$DIR/litmus-rbac.yaml" -f "$DIR/litmus-operator.yaml" >/dev/null
kubectl -n litmus set env deploy/litmus CHAOS_RUNNER_IMAGE="litmuschaos/chaos-runner:$LITMUS_VERSION" >/dev/null
kubectl -n litmus rollout status deploy/litmus --timeout=300s >&2
curl -sSfL -o "$DIR/pod-delete.yaml" "https://raw.githubusercontent.com/litmuschaos/chaos-charts/$LITMUS_VERSION/faults/kubernetes/pod-delete/fault.yaml"

cat <<ENV
AETHER_TEST_K8S_SERVER=$server
AETHER_TEST_K8S_TOKEN=$DIR/token
AETHER_TEST_K8S_CA=$DIR/ca.crt
AETHER_TEST_CHAOS_CRDS=1
AETHER_TEST_VELERO_CRDS=1
AETHER_TEST_CROSSPLANE_CRDS=1
AETHER_TEST_TEKTON_CRDS=1
AETHER_TEST_LITMUS_POD_DELETE=$DIR/pod-delete.yaml
AETHER_TEST_VELERO_LIVE=1
AETHER_TEST_CROSSPLANE_LIVE=1
AETHER_TEST_TEKTON_LIVE=1
AETHER_TEST_CHAOSMESH_LIVE=1
AETHER_TEST_LITMUS_LIVE=1
AETHER_TEST_K8S_PODS_RUN=1
ENV
