// Package kafka is the first-party provider for Apache Kafka and Kafka-compatible brokers
// (Redpanda). It discovers brokers, topics with partition health, and consumer groups with
// lag, and manages topics (create, add partitions, change allowlisted configs, delete) with
// verification from fresh metadata.
package kafka

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "kafka"

// Provider implements provider.Provider for Kafka-protocol brokers.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	topicRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,249}$`)
	// topicConfigs are the topic settings this provider may set, with value checks.
	topicConfigs = map[string]*regexp.Regexp{
		"retention.ms":        regexp.MustCompile(`^-?[0-9]{1,15}$`),
		"retention.bytes":     regexp.MustCompile(`^-?[0-9]{1,18}$`),
		"cleanup.policy":      regexp.MustCompile(`^(delete|compact|compact,delete|delete,compact)$`),
		"min.insync.replicas": regexp.MustCompile(`^[1-9]$`),
		"max.message.bytes":   regexp.MustCompile(`^[0-9]{1,10}$`),
		"compression.type":    regexp.MustCompile(`^(producer|uncompressed|gzip|snappy|lz4|zstd)$`),
		"segment.ms":          regexp.MustCompile(`^[0-9]{1,15}$`),
	}
)

type config struct {
	brokers []string
	mech    string
	user    string
	tls     bool
}

func parseConfig(m map[string]any) (config, error) {
	c := config{brokers: provider.StringListParam(m, "brokers"), mech: provider.StringParam(m, "sasl_mechanism"), user: provider.StringParam(m, "user"), tls: provider.BoolParam(m, "tls", false)}
	var errs []error
	if len(c.brokers) == 0 {
		errs = append(errs, errors.New("brokers is required (host:port list)"))
	}
	for _, b := range c.brokers {
		if _, p, err := net.SplitHostPort(b); err != nil || p == "" {
			errs = append(errs, fmt.Errorf("broker %q must be host:port", b))
		}
	}
	if c.mech == "" {
		c.mech = "none"
	}
	if !slices.Contains([]string{"none", "plain", "scram-sha-256", "scram-sha-512"}, c.mech) {
		errs = append(errs, errors.New("sasl_mechanism must be none, plain, scram-sha-256 or scram-sha-512"))
	}
	if c.mech != "none" && c.user == "" {
		errs = append(errs, errors.New("user is required with SASL"))
	}
	if c.mech == "plain" && !c.tls {
		errs = append(errs, errors.New("SASL PLAIN sends the password in clear text: enable tls"))
	}
	return c, errors.Join(errs...)
}

func configKeys() []string {
	k := make([]string, 0, len(topicConfigs))
	for s := range topicConfigs {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	topic := provider.ParamSpec{Name: "topic", Type: "string", Required: true}
	return provider.Capabilities{
		Name: Name, DisplayName: "Apache Kafka / Redpanda", Category: "messaging", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Apache Kafka 3.9 (KRaft)", "Redpanda 25"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "brokers", Type: "string_list", Required: true, Description: "Bootstrap brokers, host:port"},
			{Name: "sasl_mechanism", Type: "string", Default: "none", Enum: []string{"none", "plain", "scram-sha-256", "scram-sha-512"}},
			{Name: "user", Type: "string"}, {Name: "tls", Type: "bool", Default: false}},
		SecretHint: "The SASL password, stored as a secret reference (not needed without SASL).",
		Operations: []provider.OperationSpec{
			{Name: "kafka.create_topic", Title: "Create topic", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a topic with partitions, replication factor and allowlisted configs; verified from fresh metadata and topic configs.",
				Rollback:    "kafka.delete_topic (messages written since are lost)",
				Undo:        provider.UndoBy("kafka.delete_topic", "topic"),
				Params: []provider.ParamSpec{topic, {Name: "partitions", Type: "int", Required: true}, {Name: "replication_factor", Type: "int", Default: 1},
					{Name: "configs", Type: "object", Description: "Allowed keys: " + strings.Join(configKeys(), ", ")}}},
			{Name: "kafka.add_partitions", Title: "Add partitions", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Raises a topic's partition count. Keys hash to different partitions afterwards.", Rollback: "none: partitions cannot be removed",
				Params: []provider.ParamSpec{topic, {Name: "partitions", Type: "int", Required: true, Description: "New total"}}},
			{Name: "kafka.set_topic_config", Title: "Change topic settings", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Sets allowlisted topic configs incrementally; the plan shows current values.", Rollback: "set the previous values recorded in the plan",
				Undo:   provider.UndoBy("kafka.set_topic_config", "topic", "configs=$fact:previous"),
				Params: []provider.ParamSpec{topic, {Name: "configs", Type: "object", Required: true}}},
			{Name: "kafka.delete_topic", Title: "Delete topic", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a topic and all its messages; refused while consumer groups have committed offsets unless force is set.",
				Rollback:    "none: messages are gone", Params: []provider.ParamSpec{topic, {Name: "force", Type: "bool", Default: false}}},
			replaySpec(),
		},
		Limitations: []string{"Messages are read only by an explicit peek (no consumer group, no commit) or a replay change.", "Dead-letter relations are inferred from topic names (.dlq, -dlq, .DLT, -dlt suffixes).", "ACLs, quotas and Kafka Connect are not managed.", "SASL is implemented but tests run without authentication."},
		CatalogIDs:  []string{"CAP-INT-055", "CAP-INT-056", "CAP-DAT-009", "CAP-DAT-010"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

func open(ctx context.Context, cn provider.Connection, extra ...kgo.Opt) (*kadm.Client, *kgo.Client, config, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, nil, c, provider.Permanent("invalid connection configuration", err)
	}
	opts := []kgo.Opt{kgo.SeedBrokers(c.brokers...), kgo.Dialer(netguard.Dialer(10 * time.Second).DialContext), kgo.RequestTimeoutOverhead(10 * time.Second), kgo.ClientID("aetherion")}
	if c.tls {
		opts = append(opts, kgo.DialTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}))
	}
	switch c.mech {
	case "plain":
		opts = append(opts, kgo.SASL(plain.Auth{User: c.user, Pass: cn.Secret}.AsMechanism()))
	case "scram-sha-256":
		opts = append(opts, kgo.SASL(scram.Auth{User: c.user, Pass: cn.Secret}.AsSha256Mechanism()))
	case "scram-sha-512":
		opts = append(opts, kgo.SASL(scram.Auth{User: c.user, Pass: cn.Secret}.AsSha512Mechanism()))
	}
	opts = append(opts, extra...)
	kc, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, nil, c, provider.Permanent("invalid client settings", err)
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := kc.Ping(pctx); err != nil {
		kc.Close()
		if strings.Contains(strings.ToLower(err.Error()), "sasl") || strings.Contains(err.Error(), "authentication") {
			return nil, nil, c, provider.WithCode(provider.Permanent("authentication failed", err), provider.CodeAuth)
		}
		return nil, nil, c, provider.WithCode(provider.Transient("brokers unreachable", err), provider.CodeUnavailable)
	}
	return kadm.NewClient(kc), kc, c, nil
}

// Health pings a broker.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	_, kc, _, err := open(ctx, cn)
	if err != nil {
		return err
	}
	kc.Close()
	return nil
}

// Discover reads brokers, topics and consumer groups.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	adm, kc, c, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer kc.Close()
	md, err := adm.Metadata(ctx)
	if err != nil {
		return nil, provider.Transient("metadata failed", err)
	}
	cl := "kafka://" + md.Cluster
	if md.Cluster == "" {
		cl = "kafka://" + c.brokers[0]
	}
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"messages", "ACLs", "quotas"}}}
	rel := func(a, b, typ string, m string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: typ, Method: m, Confidence: 1})
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "kafka.cluster", Name: md.Cluster, ProviderRef: cl,
		Attrs: map[string]any{"cluster_id": md.Cluster, "controller": md.Controller, "brokers": len(md.Brokers)}})
	for _, b := range md.Brokers {
		ref := fmt.Sprintf("%s/broker/%d", cl, b.NodeID)
		rack := ""
		if b.Rack != nil {
			rack = *b.Rack
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "kafka.broker", Name: strconv.Itoa(int(b.NodeID)), ProviderRef: ref,
			Attrs: map[string]any{"host": b.Host, "port": b.Port, "rack": rack}, ObservedState: map[string]any{"controller": b.NodeID == md.Controller}})
		rel(cl, ref, "contains", provider.MethodObservedRuntime)
	}
	for _, name := range md.Topics.Names() {
		td := md.Topics[name]
		if td.IsInternal || strings.HasPrefix(name, "_") {
			continue
		}
		rf, under, offline := 0, 0, 0
		for _, pd := range td.Partitions {
			rf = max(rf, len(pd.Replicas))
			if len(pd.ISR) < len(pd.Replicas) {
				under++
			}
			if pd.Leader < 0 {
				offline++
			}
		}
		ref := cl + "/topic/" + name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "topic", Name: name, ProviderRef: ref,
			Attrs:         map[string]any{"partitions": len(td.Partitions), "replication_factor": rf},
			ObservedState: map[string]any{"under_replicated_partitions": under, "offline_partitions": offline}})
		rel(cl, ref, "contains", provider.MethodObservedConfig)
	}
	groups, err := adm.ListGroups(ctx)
	if err == nil && len(groups) > 0 {
		lags, err := adm.Lag(ctx, groups.Groups()...)
		if err == nil {
			for _, g := range lags.Sorted() {
				ref := cl + "/group/" + g.Group
				o.Entities = append(o.Entities, provider.EntityObservation{Type: "kafka.consumer_group", Name: g.Group, ProviderRef: ref,
					Attrs: map[string]any{"protocol_type": g.ProtocolType}, ObservedState: map[string]any{"state": g.State, "members": len(g.Members), "lag": g.Lag.Total()}})
				rel(cl, ref, "contains", provider.MethodObservedRuntime)
				for topic := range g.Lag {
					rel(ref, cl+"/topic/"+topic, "consumes", provider.MethodObservedRuntime)
				}
			}
		}
	}
	return o, nil
}

type params struct {
	topic      string
	partitions int
	rf         int
	configs    map[string]string
}

func parse(r provider.ChangeRequest) (params, error) {
	p := params{topic: provider.StringParam(r.Params, "topic"), partitions: provider.IntParam(r.Params, "partitions", 0), rf: provider.IntParam(r.Params, "replication_factor", 1),
		configs: map[string]string{}}
	if !topicRe.MatchString(p.topic) || p.topic == "." || p.topic == ".." || strings.HasPrefix(p.topic, "__") {
		return p, provider.Business("topic name must be 1-249 of letters, digits, '.', '_' and '-' (internal topics are off limits)")
	}
	cs, _ := r.Params["configs"].(map[string]any)
	for k, v := range cs {
		re, ok := topicConfigs[k]
		s := fmt.Sprint(v)
		if f, isF := v.(float64); isF {
			s = strconv.FormatInt(int64(f), 10)
		}
		if !ok {
			return p, provider.Business("topic config %q is not one this provider sets (%s)", k, strings.Join(configKeys(), ", "))
		}
		if !re.MatchString(s) {
			return p, provider.Business("value %q is not valid for %s", s, k)
		}
		p.configs[k] = s
	}
	switch r.Operation {
	case "kafka.create_topic", "kafka.add_partitions":
		if p.partitions < 1 || p.partitions > 10000 {
			return p, provider.Business("partitions must be 1-10000")
		}
		if p.rf < 1 || p.rf > 7 {
			return p, provider.Business("replication_factor must be 1-7")
		}
	case "kafka.set_topic_config":
		if len(p.configs) == 0 {
			return p, provider.Business("configs is required")
		}
	case "kafka.delete_topic":
	default:
		return p, provider.Business("unknown operation %q", r.Operation)
	}
	return p, nil
}

type topicState struct {
	exists     bool
	partitions int
	rf         int
	configs    map[string]string
}

func readTopic(ctx context.Context, adm *kadm.Client, topic string) (topicState, error) {
	td, err := adm.ListTopics(ctx, topic)
	if err != nil {
		return topicState{}, provider.Transient("metadata failed", err)
	}
	d, ok := td[topic]
	if !ok || d.Err != nil {
		return topicState{}, nil
	}
	st := topicState{exists: true, partitions: len(d.Partitions), configs: map[string]string{}}
	for _, pd := range d.Partitions {
		st.rf = max(st.rf, len(pd.Replicas))
	}
	rcs, err := adm.DescribeTopicConfigs(ctx, topic)
	if err == nil {
		for _, rc := range rcs {
			for _, c := range rc.Configs {
				if _, ok := topicConfigs[c.Key]; ok && c.Value != nil {
					st.configs[c.Key] = *c.Value
				}
			}
		}
	}
	return st, nil
}

// Plan reads the topic and states the change exactly.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	if r.Operation == opReplay {
		return planReplay(ctx, cn, r)
	}
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	adm, kc, c, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer kc.Close()
	st, err := readTopic(ctx, adm, ps.topic)
	if err != nil {
		return nil, err
	}
	ref := "kafka://" + c.brokers[0] + "/topic/" + ps.topic
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": st.exists, "partitions": st.partitions, "replication_factor": st.rf}}
	noop := func(d string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "topic", ProviderRef: ref, Detail: d}}
		return pl, nil
	}
	switch r.Operation {
	case "kafka.create_topic":
		if st.exists {
			if st.partitions != ps.partitions || st.rf != ps.rf {
				pl.Warnings = append(pl.Warnings, fmt.Sprintf("the topic exists with %d partitions and replication %d; create does not change it", st.partitions, st.rf))
			}
			return noop("exists")
		}
		md, err := adm.ListBrokers(ctx)
		if err == nil && len(md) < ps.rf {
			return nil, provider.Business("replication_factor %d exceeds the %d available brokers", ps.rf, len(md))
		}
		pl.Statements = []string{fmt.Sprintf("CreateTopics %s partitions=%d replication=%d configs=%v", ps.topic, ps.partitions, ps.rf, ps.configs)}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "topic", ProviderRef: ref, Detail: fmt.Sprintf("%d partitions x %d replicas", ps.partitions, ps.rf)}}
	case "kafka.add_partitions":
		if !st.exists {
			return nil, provider.WithCode(provider.Business("topic %s does not exist", ps.topic), provider.CodeNotFound)
		}
		if ps.partitions == st.partitions {
			return noop("already " + strconv.Itoa(st.partitions) + " partitions")
		}
		if ps.partitions < st.partitions {
			return nil, provider.Business("partitions can only grow (currently %d)", st.partitions)
		}
		pl.Statements = []string{fmt.Sprintf("CreatePartitions %s +%d", ps.topic, ps.partitions-st.partitions)}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "topic", ProviderRef: ref, Detail: fmt.Sprintf("partitions %d -> %d", st.partitions, ps.partitions)}}
		pl.Warnings = append(pl.Warnings, "keyed messages map to different partitions after the change; per-key ordering across the change is not preserved")
	case "kafka.set_topic_config":
		if !st.exists {
			return nil, provider.WithCode(provider.Business("topic %s does not exist", ps.topic), provider.CodeNotFound)
		}
		var diff []string
		prev := map[string]string{}
		for _, k := range sortedKeys(ps.configs) {
			if st.configs[k] != ps.configs[k] {
				diff = append(diff, fmt.Sprintf("%s: %s -> %s", k, st.configs[k], ps.configs[k]))
				prev[k] = st.configs[k]
			}
		}
		if len(diff) == 0 {
			return noop("same values")
		}
		pl.Facts["previous"] = prev
		pl.Statements = []string{"IncrementalAlterConfigs " + ps.topic}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "topic", ProviderRef: ref, Detail: strings.Join(diff, "; ")}}
	case "kafka.delete_topic":
		if !st.exists {
			return noop("already absent")
		}
		consumers, err := groupsOf(ctx, adm, ps.topic)
		if err != nil {
			return nil, err
		}
		if len(consumers) > 0 && !provider.BoolParam(r.Params, "force", false) {
			return nil, provider.Business("consumer groups %s have offsets on %s; set force to delete anyway", strings.Join(consumers, ", "), ps.topic)
		}
		pl.Statements = []string{"DeleteTopics " + ps.topic}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "topic", ProviderRef: ref, Detail: fmt.Sprintf("%d partitions", st.partitions)}}
		pl.Warnings = append(pl.Warnings, "every message in the topic is deleted")
	}
	return pl, nil
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

func groupsOf(ctx context.Context, adm *kadm.Client, topic string) ([]string, error) {
	groups, err := adm.ListGroups(ctx)
	if err != nil {
		return nil, provider.Transient("list groups failed", err)
	}
	var out []string
	for _, g := range groups.Groups() {
		offs, err := adm.FetchOffsets(ctx, g)
		if err != nil {
			continue
		}
		if _, ok := offs[topic]; ok {
			out = append(out, g)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Apply performs the topic change.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	if r.Operation == opReplay {
		return applyReplay(ctx, cn, r)
	}
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	adm, kc, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer kc.Close()
	fail := func(err error) (*provider.ApplyResult, error) {
		return nil, provider.Business("%s failed: %v", r.Operation, err)
	}
	switch r.Operation {
	case "kafka.create_topic":
		cfg := map[string]*string{}
		for k, v := range ps.configs {
			cfg[k] = &v
		}
		res, err := adm.CreateTopic(ctx, int32(ps.partitions), int16(ps.rf), cfg, ps.topic)
		if err == nil {
			err = res.Err
		}
		if err != nil && !strings.Contains(err.Error(), "TOPIC_ALREADY_EXISTS") {
			return fail(err)
		}
	case "kafka.add_partitions":
		st, err := readTopic(ctx, adm, ps.topic)
		if err != nil {
			return nil, err
		}
		if ps.partitions > st.partitions {
			res, err := adm.CreatePartitions(ctx, ps.partitions-st.partitions, ps.topic)
			if err == nil {
				err = res.Error()
			}
			if err != nil {
				return fail(err)
			}
		}
	case "kafka.set_topic_config":
		var alter []kadm.AlterConfig
		for _, k := range sortedKeys(ps.configs) {
			v := ps.configs[k]
			alter = append(alter, kadm.AlterConfig{Op: kadm.SetConfig, Name: k, Value: &v})
		}
		res, err := adm.AlterTopicConfigs(ctx, alter, ps.topic)
		if err == nil {
			for _, x := range res {
				if x.Err != nil {
					err = x.Err
				}
			}
		}
		if err != nil {
			return fail(err)
		}
	case "kafka.delete_topic":
		res, err := adm.DeleteTopic(ctx, ps.topic)
		if err == nil {
			err = res.Err
		}
		if err != nil && !strings.Contains(err.Error(), "UNKNOWN_TOPIC") {
			return fail(err)
		}
	}
	return &provider.ApplyResult{Applied: true, Output: []string{r.Operation + " " + ps.topic}}, nil
}

// Verify reads fresh metadata and configs. Topic metadata can take a moment to propagate,
// so it retries briefly before failing.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	if r.Operation == opReplay {
		return verifyReplay(ctx, cn, r)
	}
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	adm, kc, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer kc.Close()
	var ok bool
	var name, detail string
	for attempt := 0; attempt < 10; attempt++ {
		st, err := readTopic(ctx, adm, ps.topic)
		if err != nil {
			return nil, err
		}
		switch r.Operation {
		case "kafka.create_topic":
			ok = st.exists && st.partitions == ps.partitions && st.rf == ps.rf
			for k, v := range ps.configs {
				ok = ok && st.configs[k] == v
			}
			name, detail = "topic exists as requested", fmt.Sprintf("exists=%v partitions=%d replication=%d configs=%v", st.exists, st.partitions, st.rf, st.configs)
		case "kafka.add_partitions":
			ok, name, detail = st.partitions == ps.partitions, "partition count", fmt.Sprintf("%d partitions, wanted %d", st.partitions, ps.partitions)
		case "kafka.set_topic_config":
			ok = st.exists
			for k, v := range ps.configs {
				ok = ok && st.configs[k] == v
			}
			name, detail = "topic configs", fmt.Sprintf("now %v", st.configs)
		case "kafka.delete_topic":
			ok, name, detail = !st.exists, "topic is gone", fmt.Sprintf("exists=%v", st.exists)
		}
		if ok {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: detail}}}, nil
}
