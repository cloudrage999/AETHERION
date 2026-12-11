package kafka

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Topic and queue exploration (CAP-DAT-009) and controlled replay (CAP-DAT-010).

var dlqSuffixes = []string{".dlq", "-dlq", "_dlq", ".DLT", "-dlt", ".dlt"}

// dlqSource returns the topic a dead-letter topic is named after, by convention.
func dlqSource(name string) (string, bool) {
	for _, s := range dlqSuffixes {
		if strings.HasSuffix(name, s) && len(name) > len(s) {
			return strings.TrimSuffix(name, s), true
		}
	}
	return "", false
}

// MsgOverview lists topics with retained message counts and consumer groups with lag.
func (p *Provider) MsgOverview(ctx context.Context, cn provider.Connection) (*provider.MsgOverview, error) {
	adm, kc, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer kc.Close()
	td, err := adm.ListTopics(ctx)
	if err != nil {
		return nil, provider.Transient("metadata failed", err)
	}
	starts, err := adm.ListStartOffsets(ctx, td.Names()...)
	if err != nil {
		return nil, provider.Transient("start offsets failed", err)
	}
	ends, err := adm.ListEndOffsets(ctx, td.Names()...)
	if err != nil {
		return nil, provider.Transient("end offsets failed", err)
	}
	ov := &provider.MsgOverview{ObservedAt: time.Now().UTC(), Destinations: []provider.Destination{}, Groups: []provider.ConsumerGroup{},
		Notes: []string{"Message counts are end minus start offsets; compacted topics and transaction markers make them an upper bound.",
			"Dead-letter relations are inferred from topic names."}}
	byName := map[string]*provider.Destination{}
	for _, name := range td.Names() {
		d := provider.Destination{Name: name, Kind: "topic", Partitions: len(td[name].Partitions)}
		for part := range td[name].Partitions {
			s, _ := starts.Lookup(name, part)
			e, _ := ends.Lookup(name, part)
			if e.Offset > s.Offset {
				d.Messages += e.Offset - s.Offset
			}
		}
		ov.Destinations = append(ov.Destinations, d)
	}
	sort.Slice(ov.Destinations, func(i, j int) bool { return ov.Destinations[i].Name < ov.Destinations[j].Name })
	for i := range ov.Destinations {
		byName[ov.Destinations[i].Name] = &ov.Destinations[i]
	}
	for _, d := range ov.Destinations {
		if src, ok := dlqSource(d.Name); ok {
			if s := byName[src]; s != nil {
				s.DeadLetterTarget = d.Name
				byName[d.Name].DeadLetterFor = append(byName[d.Name].DeadLetterFor, src)
			}
		}
	}
	groups, err := adm.ListGroups(ctx)
	if err != nil {
		return nil, provider.Transient("list groups failed", err)
	}
	if len(groups) > 0 {
		lags, err := adm.Lag(ctx, groups.Groups()...)
		if err != nil {
			return nil, provider.Transient("lag failed", err)
		}
		for _, g := range lags.Sorted() {
			cg := provider.ConsumerGroup{Name: g.Group, State: g.State, Members: len(g.Members), Lag: g.Lag.Total()}
			for _, l := range g.Lag.Sorted() {
				cg.Lags = append(cg.Lags, provider.GroupLag{Topic: l.Topic, Partition: l.Partition, Committed: l.Commit.At, End: l.End.Offset, Lag: l.Lag})
			}
			for _, d := range ov.Destinations {
				if _, ok := g.Lag[d.Name]; ok {
					byName[d.Name].Consumers += len(g.Members)
				}
			}
			ov.Groups = append(ov.Groups, cg)
		}
	}
	return ov, nil
}

// MsgPeek reads messages with a direct partition consumer: no consumer group joins, no offset
// is committed and nothing changes on the broker.
func (p *Provider) MsgPeek(ctx context.Context, cn provider.Connection, req provider.PeekRequest) (*provider.PeekResult, error) {
	req.Clamp()
	if !topicRe.MatchString(req.Destination) {
		return nil, provider.Business("destination must be a topic name")
	}
	adm, kc, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	starts, ends, err := bounds(ctx, adm, req.Destination)
	kc.Close()
	if err != nil {
		return nil, err
	}
	want := map[int32]kgo.Offset{}
	until := map[int32]int64{}
	for part, end := range ends {
		if req.Partition != nil && part != *req.Partition {
			continue
		}
		from := max(starts[part], end-int64(req.Limit))
		if req.Offset != nil {
			if *req.Offset < starts[part] || *req.Offset > end {
				return nil, provider.Business("offset %d is outside partition %d's range [%d, %d]", *req.Offset, part, starts[part], end)
			}
			from = *req.Offset
		}
		if end > from {
			want[part] = kgo.NewOffset().At(from)
			until[part] = min(end, from+int64(req.Limit))
		}
	}
	if req.Partition != nil && len(ends) > 0 {
		if _, ok := ends[*req.Partition]; !ok {
			return nil, provider.Business("partition %d does not exist", *req.Partition)
		}
	}
	res := &provider.PeekResult{Destination: req.Destination, Method: "direct partition fetch: no consumer group, no committed offsets", Messages: []provider.Message{}}
	recs, err := fetch(ctx, cn, req.Destination, want, until)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		m := provider.Message{Partition: r.Partition, Offset: r.Offset, Key: string(r.Key)}
		ts := r.Timestamp.UTC()
		m.Timestamp = &ts
		if len(r.Headers) > 0 {
			m.Headers = map[string]string{}
			for _, h := range r.Headers {
				m.Headers[h.Key] = string(h.Value)
			}
		}
		m.SetPayload(r.Value, req.MaxPayloadBytes)
		res.Messages = append(res.Messages, m)
	}
	sort.Slice(res.Messages, func(i, j int) bool {
		a, b := res.Messages[i], res.Messages[j]
		return a.Partition < b.Partition || a.Partition == b.Partition && a.Offset < b.Offset
	})
	if len(res.Messages) > req.Limit {
		res.Messages = res.Messages[len(res.Messages)-req.Limit:]
	}
	return res, nil
}

func bounds(ctx context.Context, adm *kadm.Client, topic string) (map[int32]int64, map[int32]int64, error) {
	td, err := adm.ListTopics(ctx, topic)
	if err != nil {
		return nil, nil, provider.Transient("metadata failed", err)
	}
	if d, ok := td[topic]; !ok || d.Err != nil {
		return nil, nil, provider.WithCode(provider.Business("topic %s does not exist", topic), provider.CodeNotFound)
	}
	so, err := adm.ListStartOffsets(ctx, topic)
	if err != nil {
		return nil, nil, provider.Transient("start offsets failed", err)
	}
	eo, err := adm.ListEndOffsets(ctx, topic)
	if err != nil {
		return nil, nil, provider.Transient("end offsets failed", err)
	}
	starts, ends := map[int32]int64{}, map[int32]int64{}
	so.Each(func(o kadm.ListedOffset) { starts[o.Partition] = o.Offset })
	eo.Each(func(o kadm.ListedOffset) { ends[o.Partition] = o.Offset })
	return starts, ends, nil
}

// fetch reads each partition from its start offset up to (excluding) its until offset with a
// group-less consumer. Compaction and transaction markers leave gaps, so a partition also
// ends when the broker has nothing more to return.
func fetch(ctx context.Context, cn provider.Connection, topic string, from map[int32]kgo.Offset, until map[int32]int64) ([]*kgo.Record, error) {
	if len(from) == 0 {
		return nil, nil
	}
	_, kc, _, err := open(ctx, cn, kgo.ConsumePartitions(map[string]map[int32]kgo.Offset{topic: from}), kgo.FetchMaxWait(300*time.Millisecond))
	if err != nil {
		return nil, err
	}
	defer kc.Close()
	fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	left := map[int32]int64{}
	for k, v := range until {
		left[k] = v
	}
	var out []*kgo.Record
	idle := 0
	for len(left) > 0 && idle < 3 {
		fs := kc.PollFetches(fctx)
		if fctx.Err() != nil {
			return out, provider.Transient(fmt.Sprintf("timed out reading %s (%d partitions incomplete)", topic, len(left)), fctx.Err())
		}
		if errs := fs.Errors(); len(errs) > 0 {
			return out, provider.Transient("fetch failed", errs[0].Err)
		}
		got := 0
		fs.EachRecord(func(r *kgo.Record) {
			u, ok := left[r.Partition]
			if !ok || r.Offset >= u {
				return
			}
			got++
			out = append(out, r)
			if r.Offset >= u-1 {
				delete(left, r.Partition)
			}
		})
		if got == 0 {
			idle++
		} else {
			idle = 0
		}
	}
	return out, nil
}

// ---- kafka.replay ----

const (
	opReplay     = "kafka.replay"
	replayHeader = "aetherion-replay-of"
	maxReplay    = 10000
)

func replaySpec() provider.OperationSpec {
	return provider.OperationSpec{Name: opReplay, Title: "Replay messages", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
		Description: "Copies an offset range of one partition (for example a dead-letter topic) to a target topic with keys, values and headers, " +
			"adding an " + replayHeader + " header. Messages already replayed are skipped, so a retry does not duplicate them; verification finds every replayed offset in the target.",
		Rollback: "none: consumers may already have processed the replayed messages",
		Params: []provider.ParamSpec{{Name: "source_topic", Type: "string", Required: true}, {Name: "partition", Type: "int", Default: 0},
			{Name: "from_offset", Type: "int", Required: true}, {Name: "to_offset", Type: "int", Required: true, Description: "Exclusive; at most 10000 messages per change"},
			{Name: "target_topic", Type: "string", Required: true}}}
}

type replay struct {
	src, dst string
	part     int32
	from, to int64
}

func (r replay) id(off int64) string {
	return r.src + "/" + strconv.Itoa(int(r.part)) + "/" + strconv.FormatInt(off, 10)
}

func parseReplay(cr provider.ChangeRequest) (replay, error) {
	r := replay{src: provider.StringParam(cr.Params, "source_topic"), dst: provider.StringParam(cr.Params, "target_topic"),
		part: int32(provider.IntParam(cr.Params, "partition", 0)), from: int64(provider.IntParam(cr.Params, "from_offset", -1)), to: int64(provider.IntParam(cr.Params, "to_offset", -1))}
	for _, t := range []string{r.src, r.dst} {
		if !topicRe.MatchString(t) || strings.HasPrefix(t, "__") {
			return r, provider.Business("topic names must be valid and not internal")
		}
	}
	if r.src == r.dst {
		return r, provider.Business("source and target must differ")
	}
	if r.part < 0 || r.from < 0 || r.to <= r.from {
		return r, provider.Business("need partition >= 0 and 0 <= from_offset < to_offset")
	}
	if r.to-r.from > maxReplay {
		return r, provider.Business("at most %d messages per replay", maxReplay)
	}
	return r, nil
}

// replayState reads the source range and finds which of its offsets the target already holds.
type replayState struct {
	records []*kgo.Record
	done    map[string]bool
	window  bool // true when the target scan covered the whole target
}

func readReplay(ctx context.Context, cn provider.Connection, r replay) (*replayState, error) {
	adm, kc, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer kc.Close()
	starts, ends, err := bounds(ctx, adm, r.src)
	if err != nil {
		return nil, err
	}
	end, ok := ends[r.part]
	if !ok {
		return nil, provider.Business("partition %d of %s does not exist", r.part, r.src)
	}
	if r.from < starts[r.part] || r.to > end {
		return nil, provider.Business("range [%d, %d) is outside %s/%d's retained range [%d, %d)", r.from, r.to, r.src, r.part, starts[r.part], end)
	}
	tstarts, tends, err := bounds(ctx, adm, r.dst)
	if err != nil {
		return nil, err
	}
	recs, err := fetch(ctx, cn, r.src, map[int32]kgo.Offset{r.part: kgo.NewOffset().At(r.from)}, map[int32]int64{r.part: r.to})
	if err != nil {
		return nil, err
	}
	// Scan the tail of the target: twice the range plus slack covers a retry while other
	// producers keep writing; when it does not reach the start, verification says so.
	st := &replayState{records: recs, done: map[string]bool{}, window: true}
	scan := 2*(r.to-r.from) + 1000
	from, n := map[int32]kgo.Offset{}, map[int32]int64{}
	for part, e := range tends {
		s := max(tstarts[part], e-scan)
		if s > tstarts[part] {
			st.window = false
		}
		if e > s {
			from[part], n[part] = kgo.NewOffset().At(s), e
		}
	}
	trecs, err := fetch(ctx, cn, r.dst, from, n)
	if err != nil {
		return nil, err
	}
	for _, t := range trecs {
		for _, h := range t.Headers {
			if h.Key == replayHeader {
				st.done[string(h.Value)] = true
			}
		}
	}
	return st, nil
}

func (st *replayState) missing(r replay) []*kgo.Record {
	var out []*kgo.Record
	for _, rec := range st.records {
		if !st.done[r.id(rec.Offset)] {
			out = append(out, rec)
		}
	}
	return out
}

func planReplay(ctx context.Context, cn provider.Connection, cr provider.ChangeRequest) (*provider.Plan, error) {
	r, err := parseReplay(cr)
	if err != nil {
		return nil, err
	}
	st, err := readReplay(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	miss := st.missing(r)
	c, _ := parseConfig(cn.Config)
	ref := "kafka://" + c.brokers[0] + "/topic/" + r.dst
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"source_messages": len(st.records), "already_replayed": len(st.records) - len(miss), "to_replay": len(miss)}}
	if len(miss) == 0 {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "messages", ProviderRef: ref, Detail: "every message in the range is already in the target"}}
		return pl, nil
	}
	pl.Statements = []string{fmt.Sprintf("Produce %d records from %s/%d [%d, %d) to %s", len(miss), r.src, r.part, r.from, r.to, r.dst)}
	pl.Changes = []provider.PlannedChange{{Action: "create", Type: "messages", ProviderRef: ref, Detail: fmt.Sprintf("%d messages", len(miss))}}
	if int64(len(st.records)) < r.to-r.from {
		pl.Warnings = append(pl.Warnings, fmt.Sprintf("the range holds %d messages, not %d: compaction or transaction markers", len(st.records), r.to-r.from))
	}
	pl.Warnings = append(pl.Warnings, "consumers of the target receive these messages again; make sure they are idempotent")
	return pl, nil
}

func applyReplay(ctx context.Context, cn provider.Connection, cr provider.ChangeRequest) (*provider.ApplyResult, error) {
	r, err := parseReplay(cr)
	if err != nil {
		return nil, err
	}
	st, err := readReplay(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	miss := st.missing(r)
	if len(miss) == 0 {
		return &provider.ApplyResult{Applied: true, Output: []string{"nothing to replay"}}, nil
	}
	_, kc, _, err := open(ctx, cn, kgo.RequiredAcks(kgo.AllISRAcks()))
	if err != nil {
		return nil, err
	}
	defer kc.Close()
	out := make([]*kgo.Record, 0, len(miss))
	for _, src := range miss {
		h := append([]kgo.RecordHeader{}, src.Headers...)
		h = append(h, kgo.RecordHeader{Key: replayHeader, Value: []byte(r.id(src.Offset))})
		out = append(out, &kgo.Record{Topic: r.dst, Key: src.Key, Value: src.Value, Headers: h})
	}
	if err := kc.ProduceSync(ctx, out...).FirstErr(); err != nil {
		return nil, provider.Transient("produce failed", err)
	}
	return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("replayed %d messages from %s/%d to %s", len(out), r.src, r.part, r.dst)}}, nil
}

func verifyReplay(ctx context.Context, cn provider.Connection, cr provider.ChangeRequest) (*provider.VerifyResult, error) {
	r, err := parseReplay(cr)
	if err != nil {
		return nil, err
	}
	st, err := readReplay(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	miss := st.missing(r)
	chk := provider.Check{Name: "every source offset is in the target", Passed: len(miss) == 0,
		Detail: fmt.Sprintf("%d of %d found by %s header", len(st.records)-len(miss), len(st.records), replayHeader)}
	out := provider.Verified
	switch {
	case len(miss) > 0 && !st.window:
		out = provider.Inconclusive
		chk.Detail += "; the target scan did not reach its start, newer writes may have pushed replayed messages out of the window"
	case len(miss) > 0:
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{chk}}, nil
}
