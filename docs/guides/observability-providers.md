# Observability and delivery integrations

AETHERION reads your observability stack into the inventory, changes the few things a
platform team changes during a release (a dashboard, a silence, a promoted image tag), and
exports its own traces over OpenTelemetry. Everything below is tested against real servers
started by `scripts/test-targets.sh observability` (CI job *live-targets*).

| Provider | Tested against | Discovery | Operations |
| --- | --- | --- | --- |
| `oci_registry` | CNCF Distribution (`registry:2`) | registry, repositories, tags with their digests | promote an image **by digest** to a tag (the manifest bytes are copied, so the digest is identical); verified by resolving the tag |
| `grafana` | Grafana 11.3 | instance and version, folders, dashboards, data sources | create or update a dashboard from a JSON model (plan compares content, so an unchanged model is a noop); delete a dashboard (the plan keeps the model) |
| `alertmanager` | Alertmanager 0.27 | instance and cluster state, receivers, alerts (with `suppressed` state), active silences | create a silence for equality matchers, at most 7 days, comment required, plan lists the firing alerts it will mute; expire a silence |
| `loki` | Loki 3.2 | log streams grouped by service (`service_name`, `job`, `app`) with their label names; read-only | none (a bounded LogQL query helper returns at most 100 lines for evidence) |
| `tempo` | Tempo 2.6 | traced services and their span names from the tag search API; single-trace lookup for evidence; read-only | none |
| `zabbix` | Zabbix 7.0 LTS (`scripts/test-targets.sh infra`) | server, hosts (monitored, in maintenance, interface availability), host groups, active problems with severity and the host they affect, maintenance periods and what they suppress | create a one-time maintenance window for hosts and host groups (at most 7 days, description required, plan lists the problems active on them, optional no-data-collection); delete a maintenance window; enable or disable host monitoring; each verified by reading it back |
| `nagios` | Nagios Core 4.5 (`scripts/test-targets.sh infra`) | server, hosts and services with state, notifications, acknowledgement and downtime, scheduled downtimes and what they suppress | schedule fixed downtime for a host or service (at most 7 days, identified by its comment); cancel it; enable or disable host notifications; Nagios processes commands asynchronously, so each change is verified by polling the status JSON for up to 90 seconds |
| `jaeger` | Jaeger 1.62 | traced services with their operations, and the service call graph as runtime-observed `calls` relationships; read-only | none |
| `prometheus` | Prometheus 3.0 (`scripts/test-targets.sh prometheus`) | instance and version, scrape jobs and target health, rule groups; PromQL range queries, exemplars and series for correlations; read-only | none |

Common rules:

- Credentials are secret references. Grafana prefers a service account token, Zabbix needs an
  API token (Zabbix 6.4 or later with Bearer authentication); the others
  accept an optional token or basic-auth password for a fronting proxy.
- Plain `http://` endpoints are refused unless the connection sets `allow_http`, so a token
  never travels unencrypted by accident.
- Log lines, trace payloads and image layers are never copied into the inventory.

## Correlating metrics, logs and traces

`POST /api/v1/orgs/{org}/correlations` (permission `ops:respond`) gathers the evidence for one
request or incident window. Give a `trace_id`, or an `exemplar_query` (a PromQL histogram
query) from which the highest-value exemplar's trace is picked, plus any of
`tempo_connection_id`, `loki_connection_id` and `prometheus_connection_id`.

A worker, never the control plane, then:

1. reads the trace from Tempo and lists its spans (service, name, span and parent ids, start,
   duration) and the window they cover;
2. queries Loki for lines in that window, one minute either side, that mention the trace id,
   limited to the trace's services through `service_label` (default `service_name`);
3. runs each `metric_queries` entry over the same window, with `$service` replaced by the
   trace's services, at 120 steps.

The result is stored and returned by `GET /correlations/{id}`; link it to an incident with
`incident_id`. Missing connections are skipped and reported, not invented. Connection secrets
are brokered to the worker per job and never appear in the result. Tested end to end against
Prometheus 3.0, Loki 3.2 and Tempo 2.6 (`internal/api/correlation_e2e_test.go`).

## Exporting AETHERION's own traces (OpenTelemetry)

Set these on `aetherd` and `aeth-worker`:

| Variable | Meaning |
| --- | --- |
| `AETHER_OTLP_ENDPOINT` | OTLP/HTTP base URL, for example `http://otel-collector:4318`. Empty disables tracing (no overhead). |
| `AETHER_OTLP_HEADERS` | Optional `key=value,key2=value2` headers, for example an authorization header for a hosted backend. |
| `AETHER_OTEL_SAMPLE_RATIO` | Fraction of new traces to keep, `(0,1]`, default 1. Requests that arrive with a sampled `traceparent` are always kept. |
| `AETHER_OTEL_SERVICE_NAME` | Overrides `aetherd` / `aeth-worker`. |

What you get:

- One server span per API request, named by **route template** (`POST /api/v1/orgs/{org}/changes`),
  with method, route and status; 5xx responses are marked as errors. Health and metrics
  endpoints are not traced.
- Inbound W3C `traceparent` headers are continued, and every response carries `Traceparent`
  so a client can find its request in the tracing backend.
- One span per worker job (`job change.apply`, `job discovery.run`, ...) with job id, kind and
  the normalized error code on failure.
- Spans are batched in memory (bounded queue; overflow is counted as dropped, never blocks a
  request) and posted as OTLP/JSON, so any OTLP receiver works: the OpenTelemetry Collector,
  Jaeger, Tempo, or a vendor endpoint.

Limits: the exporter is AETHERION's own (no OpenTelemetry SDK dependency). Worker job spans
start a new trace rather than continuing the API request that queued the job. Metrics stay on
the Prometheus `/metrics` endpoint; logs stay on stdout.

The exporter is tested against two OTLP receivers: Jaeger and Tempo.

Not tested here: Harbor, GHCR and other registries behind token services (the Bearer challenge
flow is implemented but only exercised against an open registry), Tempo's service graph (it
needs the metrics-generator and Prometheus), Grafana alerting.
