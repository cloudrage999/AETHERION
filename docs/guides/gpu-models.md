# GPUs and hosted models on Kubernetes

AETHERION finds GPU capacity in your Kubernetes clusters, sets GPU quotas, hosts model servers
on GPUs and publishes them as AI gateway endpoints. Everything goes through the Kubernetes
provider and the change pipeline.

> **Honest status.** No real GPU has been used. The tests advertise `nvidia.com/gpu` as an
> extended resource on a node (the way device plugins do) and run busybox as the "model
> server". They prove the Kubernetes mechanics: discovery, quota enforcement by the API server,
> scheduling, rollout and the gateway endpoint. They do not prove GPU compute or a real vLLM
> server. On k3s in the development workspace no pod starts, so the model's pod is bound to the
> GPU node with the scheduler's binding API. In the kind job (`AETHER_TEST_K8S_PODS_RUN`) the
> pod is scheduled and becomes ready for real.

## Discovery (CAP-AIC-001)

Each `k8s.node` records:
- `gpus`, the capacity of `nvidia.com/gpu`, `amd.com/gpu` and `gpu.intel.com/*`;
- `gpu_model` and `gpu_memory_mib`, from GPU Feature Discovery or device plugin labels;
- `gpus_allocatable`, `gpus_allocated` and `gpus_free`, counting the GPUs held by pods on the
  node that have not finished.

Deployments that request GPUs record `gpus_per_replica`. GPU nodes also appear in the canonical
GPU Resource view.

## GPU quotas (CAP-AIC-002)

`kubernetes.set_gpu_quota` (`namespace`, `gpus`, `gpu_resource`) applies the ResourceQuota
`aetherion-gpu`. The API server then refuses new pods that would go over it. Pods already
running keep their GPUs. Together with each pod's GPU limit and the scheduler, this is how GPUs
are allocated to teams.

## Hosting a model (CAP-AIC-003)

`kubernetes.deploy_model` applies a Deployment and a ClusterIP Service. Parameters:
- `image`, pinned by digest (`registry/repo@sha256:...`);
- `model`, passed as `MODEL` and recorded in the `aetherion.io/model` annotation;
- `gpus`, `gpu_resource`, `replicas`, `port`, `memory`, and `args` (`{model}` is replaced).

The pod gets GPU limits, a toleration for GPU node taints, a TCP readiness probe and no service
account token. The plan is a server dry run, and verification waits for the rollout.

```json
{"operation": "kubernetes.deploy_model", "params": {"namespace": "models", "name": "llama",
 "image": "docker.io/vllm/vllm-openai@sha256:...", "model": "meta-llama/Llama-3.1-8B-Instruct",
 "gpus": 1, "args": ["--model", "{model}", "--port", "8000"]}}
```

## Inference endpoints (CAP-AIC-004)

After discovery, publish the model server as a gateway endpoint:

```http
POST /api/v1/orgs/{org}/ai/endpoints/from-workload
{"entity_id": "<the k8s.deployment>", "name": "llama-8b"}
```

The endpoint points at `http://<name>.<namespace>.svc:<port>`. Provider is `vllm` by default
(`openai_compatible` and `ollama` also work). It is a `dedicated_gpu` endpoint, with the GPU
count per replica and the GPU model of the cluster's GPU nodes when they all report the same
one; otherwise it is `customer_hosted`. The default data classification ceiling is
`restricted`, because the model runs on your own infrastructure.

The control plane must be able to reach the service, for example when AETHERION runs in the same
cluster through the Helm chart. Plain HTTP to private addresses needs
`AETHER_AI_ALLOW_PRIVATE_URLS`.

## Tests

- `TestLiveGPUHosting` (providers/kubernetes): GPU quota, model hosting, the quota refusing an
  extra GPU pod, and GPU discovery with allocation. Runs on k3s, and in the kind job with real
  scheduling and readiness.
- `TestHostedModelEndpoint` (internal/api): discovery of a GPU node and a model server, then the
  gateway endpoint created from the workload.
