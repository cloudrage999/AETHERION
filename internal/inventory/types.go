package inventory

import (
	"fmt"
	"sort"
)

// TypeSpec describes an entity type with a JSON Schema for its attributes (CAP-RES-007).
type TypeSpec struct {
	Type        string         `json:"type"`
	Title       string         `json:"title"`
	Category    string         `json:"category"`
	Description string         `json:"description"`
	Schema      map[string]any `json:"schema"`
}

func obj(props map[string]string, required ...string) map[string]any {
	p := map[string]any{}
	for k, t := range props {
		p[k] = map[string]any{"type": t}
	}
	s := map[string]any{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": p, "additionalProperties": true}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var registry = map[string]TypeSpec{}

func reg(t, title, cat, desc string, schema map[string]any) {
	registry[t] = TypeSpec{Type: t, Title: title, Category: cat, Description: desc, Schema: schema}
}

func init() {
	reg("postgres.server", "PostgreSQL server", "data", "A PostgreSQL instance.", obj(map[string]string{"version": "string", "version_num": "integer", "host": "string", "port": "integer", "simulated": "boolean"}))
	reg("postgres.database", "PostgreSQL database", "data", "A database inside a server.", obj(map[string]string{"owner": "string", "encoding": "string"}))
	reg("postgres.schema", "PostgreSQL schema", "data", "A namespace inside a database.", obj(map[string]string{"owner": "string"}))
	reg("postgres.table", "PostgreSQL table", "data", "A table, possibly partitioned.", obj(map[string]string{"schema": "string", "partitioned": "boolean", "row_level_security": "boolean"}, "schema"))
	reg("postgres.vector_collection", "PostgreSQL vector collection", "data", "A pgvector table for retrieval: id, content, metadata and a fixed-dimension embedding.", obj(map[string]string{"schema": "string", "metric": "string", "dimensions": "string"}, "schema"))
	reg("postgres.view", "PostgreSQL view", "data", "A view.", obj(map[string]string{"schema": "string"}, "schema"))
	reg("postgres.materialized_view", "PostgreSQL materialized view", "data", "A materialized view.", obj(map[string]string{"schema": "string"}, "schema"))
	reg("postgres.index", "PostgreSQL index", "data", "An index.", obj(map[string]string{"schema": "string"}))
	reg("postgres.role", "PostgreSQL role", "identity", "A login or group role.", obj(map[string]string{"superuser": "boolean", "login": "boolean", "createdb": "boolean", "replication": "boolean"}))
	reg("postgres.extension", "PostgreSQL extension", "data", "An installed extension.", obj(map[string]string{"version": "string"}))
	reg("k8s.cluster", "Kubernetes cluster", "compute", "A Kubernetes cluster.", obj(map[string]string{"distribution": "string", "version": "string", "simulated": "boolean"}))
	reg("k8s.namespace", "Kubernetes namespace", "compute", "A namespace in a cluster.", obj(map[string]string{"simulated": "boolean"}))
	reg("k8s.deployment", "Kubernetes deployment", "compute", "A deployment of a workload.", obj(map[string]string{"simulated": "boolean"}))
	reg("k8s.node", "Kubernetes node", "compute", "A node of a cluster.", obj(map[string]string{"kubelet_version": "string", "os_image": "string", "architecture": "string"}))
	reg("k8s.statefulset", "Kubernetes stateful set", "compute", "A stateful workload.", obj(map[string]string{"namespace": "string", "images": "array"}))
	reg("k8s.daemonset", "Kubernetes daemon set", "compute", "A workload on every node.", obj(map[string]string{"namespace": "string", "images": "array"}))
	reg("k8s.cronjob", "Kubernetes cron job", "compute", "A scheduled job.", obj(map[string]string{"namespace": "string", "schedule": "string"}))
	reg("k8s.service", "Kubernetes service", "network", "A service routing to workloads.", obj(map[string]string{"namespace": "string", "service_type": "string"}))
	reg("k8s.ingress", "Kubernetes ingress", "network", "HTTP routing into the cluster.", obj(map[string]string{"namespace": "string", "tls": "boolean", "hosts": "array"}))
	reg("k8s.networkpolicy", "Kubernetes network policy", "network", "Pod-level network segmentation.", obj(map[string]string{"namespace": "string"}))
	reg("k8s.pvc", "Kubernetes volume claim", "storage", "A persistent volume claim.", obj(map[string]string{"namespace": "string", "requested": "string"}))
	reg("k8s.pv", "Kubernetes persistent volume", "storage", "A persistent volume.", obj(map[string]string{"capacity": "string", "reclaim_policy": "string"}))
	reg("k8s.storageclass", "Kubernetes storage class", "storage", "A storage class.", obj(map[string]string{"provisioner": "string"}))
	reg("k8s.configmap", "Kubernetes config map", "compute", "Configuration (contents are not copied).", obj(map[string]string{"namespace": "string", "keys": "integer"}))
	reg("k8s.resourcequota", "Kubernetes resource quota", "compute", "Namespace quota with usage.", obj(map[string]string{"namespace": "string", "hard": "object"}))
	reg("k8s.hpa", "Kubernetes autoscaler", "compute", "A horizontal pod autoscaler.", obj(map[string]string{"namespace": "string"}))
	reg("gitops.application", "GitOps application", "delivery", "An Argo CD Application or Flux Kustomization/HelmRelease.", obj(map[string]string{"tool": "string", "namespace": "string"}, "tool"))
	reg("host.filesystem", "Filesystem", "storage", "A mounted filesystem on a host.", obj(map[string]string{"device": "string", "mount": "string", "size_kb": "integer"}))
	reg("host.interface", "Network interface", "network", "A network interface on a host.", obj(map[string]string{"mac": "string", "mtu": "integer"}))
	reg("host.listener", "Listening port", "network", "A TCP port a host listens on.", obj(map[string]string{"address": "string", "port": "integer", "protocol": "string"}))
	reg("tofu.workspace", "OpenTofu workspace", "infrastructure", "A workspace whose state AETHERION manages.", obj(map[string]string{"workspace": "string"}))
	reg("tofu.resource", "OpenTofu resource", "infrastructure", "A resource recorded in a workspace state.", obj(map[string]string{"resource_type": "string", "provider": "string"}))
	reg("packer.image", "Packer-built image", "infrastructure", "An image built by a Packer template through AETHERION.", obj(map[string]string{"image": "string", "image_id": "string", "template_sha256": "string"}))
	reg("mysql.server", "MySQL server", "data", "A MySQL or MariaDB server.", obj(map[string]string{"version": "string"}))
	reg("mysql.database", "MySQL database", "data", "A database (schema).", obj(map[string]string{"charset": "string"}))
	reg("mysql.table", "MySQL table", "data", "A table.", obj(map[string]string{"schema": "string", "engine": "string"}))
	reg("mysql.view", "MySQL view", "data", "A view.", obj(map[string]string{"schema": "string"}))
	reg("mysql.account", "MySQL account", "identity", "An account (no credentials are read).", obj(map[string]string{"host": "string"}))
	reg("cache.keyspace", "Cache keyspace", "data", "A logical database of a cache.", obj(map[string]string{}))
	reg("mongodb.server", "MongoDB server", "data", "A MongoDB server or replica set member.", obj(map[string]string{"version": "string", "topology": "string"}))
	reg("mongodb.database", "MongoDB database", "data", "A database.", obj(map[string]string{}))
	reg("mongodb.collection", "MongoDB collection", "data", "A collection with its indexes.", obj(map[string]string{"database": "string", "indexes": "array"}))
	reg("kafka.cluster", "Kafka cluster", "messaging", "A Kafka or Redpanda cluster.", obj(map[string]string{"cluster_id": "string"}))
	reg("kafka.broker", "Kafka broker", "messaging", "A broker.", obj(map[string]string{"host": "string"}))
	reg("kafka.consumer_group", "Kafka consumer group", "messaging", "A consumer group with lag.", obj(map[string]string{"protocol_type": "string"}))
	reg("rabbitmq.cluster", "RabbitMQ cluster", "messaging", "A RabbitMQ cluster.", obj(map[string]string{"version": "string"}))
	reg("rabbitmq.node", "RabbitMQ node", "messaging", "A node.", obj(map[string]string{}))
	reg("rabbitmq.vhost", "RabbitMQ virtual host", "messaging", "A virtual host.", obj(map[string]string{}))
	reg("clickhouse.server", "ClickHouse server", "data", "A ClickHouse server.", obj(map[string]string{"version": "string"}))
	reg("clickhouse.database", "ClickHouse database", "data", "A database.", obj(map[string]string{"engine": "string"}))
	reg("clickhouse.table", "ClickHouse table", "data", "A table.", obj(map[string]string{"engine": "string"}))
	reg("clickhouse.disk", "ClickHouse disk", "storage", "A storage disk.", obj(map[string]string{}))
	reg("s3.service", "Object storage service", "storage", "An S3-compatible endpoint.", obj(map[string]string{"region": "string"}))
	reg("s3.bucket", "Bucket", "storage", "An S3 bucket.", obj(map[string]string{"versioning": "string"}))
	reg("oci.registry", "OCI registry", "delivery", "An OCI distribution registry.", obj(map[string]string{}))
	reg("oci.repository", "Image repository", "delivery", "A repository of images in a registry.", obj(map[string]string{"tags": "object"}))
	reg("oci.tag", "Image tag", "delivery", "A tag pointing at a manifest digest.", obj(map[string]string{}))
	reg("grafana.instance", "Grafana", "observability", "A Grafana server.", obj(map[string]string{"version": "string"}))
	reg("grafana.folder", "Grafana folder", "observability", "A dashboard folder.", obj(map[string]string{"uid": "string"}))
	reg("grafana.dashboard", "Dashboard", "observability", "A Grafana dashboard.", obj(map[string]string{"uid": "string", "folder": "string"}))
	reg("grafana.datasource", "Data source", "observability", "A Grafana data source.", obj(map[string]string{"type": "string", "url": "string"}))
	reg("alertmanager.instance", "Alertmanager", "observability", "An Alertmanager (or cluster member).", obj(map[string]string{"version": "string"}))
	reg("alertmanager.receiver", "Alert receiver", "observability", "A notification receiver.", obj(map[string]string{}))
	reg("alertmanager.alert", "Alert", "observability", "An alert known to Alertmanager.", obj(map[string]string{"labels": "object"}))
	reg("alertmanager.silence", "Silence", "observability", "An active or pending silence.", obj(map[string]string{"comment": "string"}))
	reg("loki.instance", "Loki", "observability", "A Loki log store.", obj(map[string]string{}))
	reg("loki.log_stream", "Log streams of a service", "observability", "The log streams of one service.", obj(map[string]string{"service": "string"}))
	reg("jaeger.instance", "Jaeger", "observability", "A Jaeger tracing backend.", obj(map[string]string{}))
	reg("jaeger.service", "Traced service", "observability", "A service that emits traces.", obj(map[string]string{"service": "string"}))
	reg("tempo.instance", "Tempo", "observability", "A Grafana Tempo tracing backend.", obj(map[string]string{}))
	reg("tempo.service", "Traced service", "observability", "A service that sends traces to Tempo.", obj(map[string]string{"service": "string"}))
	reg("mssql.server", "SQL Server instance", "database", "A Microsoft SQL Server instance.", obj(map[string]string{"version": "string", "edition": "string"}))
	reg("mssql.database", "SQL Server database", "database", "A database on SQL Server.", obj(map[string]string{"recovery_model": "string"}))
	reg("mssql.table", "SQL Server table", "database", "A user table.", obj(map[string]string{"schema": "string", "database": "string"}))
	reg("mssql.login", "SQL Server login", "identity", "A server login (no credentials).", obj(map[string]string{"type": "string"}))
	reg("mssql.availability_group", "Availability group", "database", "An Always On availability group.", obj(map[string]string{}))
	reg("docker.engine", "Docker engine", "compute", "A Docker Engine host.", obj(map[string]string{"version": "string", "os": "string"}))
	reg("docker.container", "Container", "compute", "A Docker container.", obj(map[string]string{"image": "string", "id": "string"}))
	reg("docker.image", "Container image", "compute", "A local image.", obj(map[string]string{"id": "string"}))
	reg("docker.network", "Docker network", "network", "A Docker network.", obj(map[string]string{"driver": "string"}))
	reg("docker.volume", "Docker volume", "storage", "A named volume.", obj(map[string]string{"driver": "string"}))
	reg("file.store", "File store", "storage", "An SFTP, SMB or WebDAV location.", obj(map[string]string{"protocol": "string"}))
	reg("file.directory", "Directory", "storage", "A top-level directory of a file store.", obj(map[string]string{"path": "string"}))
	reg("host", "Host", "compute", "A physical or virtual machine.", obj(map[string]string{"cpu": "integer", "memory_gb": "integer", "simulated": "boolean"}))
	reg("cache", "Cache", "data", "An in-memory cache or key-value store.", obj(map[string]string{"simulated": "boolean"}))
	reg("topic", "Message topic", "messaging", "A topic or queue on a broker.", obj(map[string]string{"simulated": "boolean"}))
}

// Types lists the registered entity types, sorted.
func Types() []TypeSpec {
	out := make([]TypeSpec, 0, len(registry))
	for _, t := range registry {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out
}

func jsonType(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case bool:
		return "boolean"
	case int, int32, int64, uint, uint32, uint64:
		return "integer"
	case float32, float64:
		f := fmt.Sprint(v)
		for _, c := range f {
			if c == '.' || c == 'e' {
				return "number"
			}
		}
		return "integer"
	case map[string]any:
		return "object"
	case []any, []string:
		return "array"
	case nil:
		return "null"
	}
	return "unknown"
}

// ValidateAttrs checks attributes against the registered schema. It returns ok=false for an
// unregistered type, and a list of problems for registered ones.
func ValidateAttrs(typ string, attrs map[string]any) (bool, []string) {
	t, ok := registry[typ]
	if !ok {
		return false, nil
	}
	var problems []string
	props, _ := t.Schema["properties"].(map[string]any)
	if req, ok := t.Schema["required"].([]string); ok {
		for _, r := range req {
			if _, ok := attrs[r]; !ok {
				problems = append(problems, fmt.Sprintf("%s: missing required attribute %s", typ, r))
			}
		}
	}
	for k, v := range attrs {
		p, ok := props[k].(map[string]any)
		if !ok {
			continue
		}
		want := p["type"].(string)
		got := jsonType(v)
		if got != want && !(want == "number" && got == "integer") {
			problems = append(problems, fmt.Sprintf("%s: attribute %s is %s, schema says %s", typ, k, got, want))
		}
	}
	sort.Strings(problems)
	return true, problems
}
