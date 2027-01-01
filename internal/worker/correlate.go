package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/clip"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/loki"
	"github.com/aetherion/aetherion/providers/prometheus"
	"github.com/aetherion/aetherion/providers/tempo"
)

var (
	traceIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	labelRe   = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,63}$`)
)

// runCorrelate joins metrics, traces and logs for one request (CAP-OBS-002). Every query is
// bounded; log lines are cut to 500 characters.
func (w *Worker) runCorrelate(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.CorrelateInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	conn := func(ref *jobs.ConnectionRef, want string) (provider.Connection, error) {
		role := want
		if want == tempo.Name {
			role = "" // the job's own connection
		}
		p, c, err := w.connectionAs(ctx, job, *ref, role)
		if err != nil {
			return c, err
		}
		if p.Describe().Name != want {
			return c, provider.Permanent(fmt.Sprintf("the %s connection uses provider %s", want, p.Describe().Name), nil)
		}
		return c, nil
	}
	tc, err := conn(&in.Tempo, tempo.Name)
	if err != nil {
		return nil, err
	}
	var lc, pc *provider.Connection
	if in.Loki != nil {
		c, err := conn(in.Loki, loki.Name)
		if err != nil {
			return nil, err
		}
		lc = &c
	}
	if in.Prometheus != nil {
		c, err := conn(in.Prometheus, prometheus.Name)
		if err != nil {
			return nil, err
		}
		pc = &c
	}
	return Correlate(ctx, in, tc, lc, pc)
}

// Correlate is the engine, separate from job plumbing.
func Correlate(ctx context.Context, in jobs.CorrelateInput, tc provider.Connection, lc, pc *provider.Connection) (*jobs.CorrelateResult, error) {
	res := &jobs.CorrelateResult{TraceID: in.TraceID, Notes: []string{}, Spans: []jobs.CorrelateSpan{}, Logs: []jobs.CorrelateLog{}, Metrics: []jobs.CorrelateSeries{}}
	if res.TraceID == "" {
		if pc == nil || in.ExemplarQuery == "" {
			return nil, provider.Permanent("a trace id, or an exemplar query with a Prometheus connection, is required", nil)
		}
		ex, err := prometheus.Exemplars(ctx, *pc, in.ExemplarQuery, in.Start, in.End)
		if err != nil {
			return nil, err
		}
		if len(ex) == 0 {
			return nil, provider.WithCode(provider.Business("no exemplars with a trace id for %s in the range", in.ExemplarQuery), provider.CodeNotFound)
		}
		seen := map[string]bool{}
		for _, e := range ex {
			if len(res.Exemplars) < 20 {
				res.Exemplars = append(res.Exemplars, jobs.CorrelateExemplar{TraceID: e.TraceID, Value: e.Value, At: e.At, Series: e.Series})
			}
			if !seen[e.TraceID] {
				seen[e.TraceID] = true
				if res.TraceID == "" {
					res.TraceID = e.TraceID
				} else if len(res.OtherTraces) < 10 {
					res.OtherTraces = append(res.OtherTraces, e.TraceID)
				}
			}
		}
		res.Notes = append(res.Notes, fmt.Sprintf("trace chosen from the exemplar with the highest value (%g)", ex[0].Value))
	}
	if !traceIDRe.MatchString(res.TraceID) {
		return nil, provider.Permanent("trace id must be 32 lowercase hex characters", nil)
	}
	spans, err := tempo.Trace(ctx, tc, res.TraceID)
	if err != nil {
		return nil, err
	}
	if len(spans) == 0 {
		return nil, provider.WithCode(provider.Business("trace %s has no spans", res.TraceID), provider.CodeNotFound)
	}
	svcs := map[string]bool{}
	var first, last time.Time
	for _, s := range spans {
		res.Spans = append(res.Spans, jobs.CorrelateSpan{Service: s.Service, Name: s.Name, SpanID: s.SpanID, ParentID: s.ParentID, Start: s.Start, DurationMS: s.DurationMS, Error: s.Error})
		svcs[s.Service] = true
		end := s.Start.Add(time.Duration(s.DurationMS * float64(time.Millisecond)))
		if first.IsZero() || s.Start.Before(first) {
			first = s.Start
		}
		if end.After(last) {
			last = end
		}
		if s.Error {
			res.Errors++
		}
	}
	sort.Slice(res.Spans, func(i, j int) bool { return res.Spans[i].Start.Before(res.Spans[j].Start) })
	for s := range svcs {
		res.Services = append(res.Services, s)
	}
	sort.Strings(res.Services)
	res.WindowStart, res.WindowEnd = first.Add(-time.Minute), last.Add(time.Minute)
	label := in.ServiceLabel
	if label == "" {
		label = "service_name"
	}
	if !labelRe.MatchString(label) {
		return nil, provider.Permanent("service_label must be a label name", nil)
	}
	quoted := make([]string, len(res.Services))
	for i, s := range res.Services {
		quoted[i] = regexp.QuoteMeta(s)
	}
	if lc != nil {
		q := fmt.Sprintf(`{%s=~"%s"} |= "%s"`, label, strings.ReplaceAll(strings.Join(quoted, "|"), `\`, `\\`), res.TraceID)
		lines, err := loki.QueryRange(ctx, *lc, q, res.WindowStart, res.WindowEnd, 100)
		if err != nil {
			res.Notes = append(res.Notes, "logs: "+err.Error())
		}
		for _, l := range lines {
			text := l.Text
			if len(text) > 500 {
				text = clip.Text(text, 500) + "…"
			}
			res.Logs = append(res.Logs, jobs.CorrelateLog{At: l.At, Service: l.Labels[label], Text: text})
		}
		sort.Slice(res.Logs, func(i, j int) bool { return res.Logs[i].At.Before(res.Logs[j].At) })
		if len(lines) == 100 {
			res.Notes = append(res.Notes, "logs capped at 100 lines")
		}
	} else {
		res.Notes = append(res.Notes, "no Loki connection: logs not correlated")
	}
	if pc != nil {
		for _, mq := range in.MetricQueries {
			for _, s := range res.Services {
				q := strings.ReplaceAll(mq, "$service", s)
				step := res.WindowEnd.Sub(res.WindowStart) / 120 // about 120 points, at least a second apart
				series, err := prometheus.QueryRange(ctx, *pc, q, res.WindowStart, res.WindowEnd, step)
				if err != nil {
					res.Notes = append(res.Notes, fmt.Sprintf("metrics %q: %v", q, err))
					continue
				}
				for _, se := range series {
					res.Metrics = append(res.Metrics, jobs.CorrelateSeries{Query: q, Service: s, Labels: se.Labels, Points: se.Points})
				}
				if !strings.Contains(mq, "$service") {
					break // the same query for every service: run once
				}
			}
		}
	} else if len(in.MetricQueries) > 0 {
		res.Notes = append(res.Notes, "no Prometheus connection: metrics not correlated")
	}
	return res, nil
}
