package kafka

import (
	"context"
	"crypto/rand"
	"strings"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// BenchWorkloads lists the broker benchmarks (CAP-NEX-031).
func (p *Provider) BenchWorkloads() []provider.BenchWorkload {
	return []provider.BenchWorkload{
		{Name: "metadata", Kind: "broker", Description: "Metadata request round trips: broker reachability and request latency, no data written."},
		{Name: "produce", Kind: "broker", Writes: true, Description: "Synchronous produce of random payloads with acks=all to a topic whose name starts with bench- (refused otherwise, so real topics are never written).",
			Params: []provider.ParamSpec{{Name: "topic", Type: "string", Required: true}, {Name: "size_bytes", Type: "int", Default: 1024, Description: "1 to 1048576"}}},
	}
}

// Bench runs a broker workload.
func (p *Provider) Bench(ctx context.Context, cn provider.Connection, req bench.Request) (*bench.Result, error) {
	if err := req.Validate(); err != nil {
		return nil, provider.Business("%v", err)
	}
	adm, kc, c, err := open(ctx, cn, kgo.RequiredAcks(kgo.AllISRAcks()), kgo.ProducerLinger(0))
	if err != nil {
		return nil, err
	}
	defer kc.Close()
	version := "unknown"
	if bv, err := adm.ApiVersions(ctx); err == nil {
		for _, v := range bv {
			if v.Err == nil {
				version = "API versions of " + v.VersionGuess()
				break
			}
		}
	}
	target := "kafka://" + c.brokers[0]
	switch req.Workload {
	case "metadata":
		return bench.Run(ctx, req, target, version, func(ctx context.Context) error {
			_, err := adm.BrokerMetadata(ctx)
			return err
		})
	case "produce":
		topic := provider.StringParam(req.Params, "topic")
		size := provider.IntParam(req.Params, "size_bytes", 1024)
		if !strings.HasPrefix(topic, "bench-") || !topicRe.MatchString(topic) {
			return nil, provider.Business("produce benchmarks only write to topics named bench-*")
		}
		if size < 1 || size > 1<<20 {
			return nil, provider.Business("size_bytes must be 1-1048576")
		}
		if _, ends, err := bounds(ctx, adm, topic); err != nil {
			return nil, err
		} else if len(ends) == 0 {
			return nil, provider.Business("topic %s has no partitions", topic)
		}
		payload := make([]byte, size)
		_, _ = rand.Read(payload)
		res, err := bench.Run(ctx, req, target+"/topic/"+topic, version, func(ctx context.Context) error {
			return kc.ProduceSync(ctx, &kgo.Record{Topic: topic, Value: payload}).FirstErr()
		})
		if res != nil {
			res.Metrics = map[string]float64{"mb_per_s": res.Throughput * float64(size) / (1 << 20)}
		}
		return res, err
	}
	return nil, provider.Business("unknown workload %q", req.Workload)
}
