// Package metrics defines the platform's Prometheus metrics.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Registry is the platform metrics registry.
var Registry = prometheus.NewRegistry()

var (
	HTTPRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aether_http_requests_total", Help: "HTTP requests by route and status class.",
	}, []string{"route", "method", "code"})
	HTTPDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "aether_http_request_duration_seconds", Help: "HTTP request latency.",
		Buckets: prometheus.ExponentialBuckets(0.002, 2, 12),
	}, []string{"route", "method"})
	AuthzDecisions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aether_authz_decisions_total", Help: "Authorization decisions.",
	}, []string{"permission", "decision"})
	JobsEnqueued = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aether_jobs_enqueued_total", Help: "Jobs enqueued by kind.",
	}, []string{"kind"})
	JobsFinished = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aether_jobs_finished_total", Help: "Jobs finished by kind and outcome.",
	}, []string{"kind", "outcome"})
	OutboxDelivered = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aether_outbox_delivered_total", Help: "Outbox events delivered.",
	})
	ChangesByOutcome = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aether_changes_terminal_total", Help: "Changes reaching a terminal state.",
	}, []string{"status"})
	HTTPShed = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aether_http_shed_total", Help: "Requests rejected by load shedding.",
	})
)

func init() {
	Registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		HTTPRequests, HTTPDuration, AuthzDecisions, JobsEnqueued, JobsFinished, OutboxDelivered, ChangesByOutcome, HTTPShed)
}
