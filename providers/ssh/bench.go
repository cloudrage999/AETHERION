package ssh

import (
	"context"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// BenchWorkloads lists the network benchmarks (CAP-NEX-031). Neither runs a command.
func (p *Provider) BenchWorkloads() []provider.BenchWorkload {
	return []provider.BenchWorkload{
		{Name: "ssh_roundtrip", Kind: "network", Description: "Keepalive requests over one established SSH connection per worker: the network round trip plus server scheduling, no command runs."},
		{Name: "ssh_handshake", Kind: "network", OpenLoopOnly: true, Description: "A full SSH handshake with the pinned host key and public-key authentication, then close; at most 10 per second, because sshd throttles bursts of new connections (MaxStartups, per-source penalties)."},
	}
}

// Bench runs a network workload.
func (p *Provider) Bench(ctx context.Context, cn provider.Connection, req bench.Request) (*bench.Result, error) {
	if err := req.Validate(); err != nil {
		return nil, provider.Business("%v", err)
	}
	cfg, err := parseConfig(cn.Config)
	if err != nil {
		return nil, provider.Permanent("invalid connection configuration", err)
	}
	// One handshake first: it checks the host key and credentials and reads the server version.
	s, err := dial(ctx, cn)
	if err != nil {
		return nil, err
	}
	version := string(s.cl.ServerVersion())
	s.cl.Close()
	var op bench.Op
	switch req.Workload {
	case "ssh_roundtrip":
		// Bare TCP connects are not offered: OpenSSH penalizes sources that connect without
		// authenticating, so such a benchmark would lock the worker out.
		sessions := make(chan *session, req.Concurrency)
		for i := 0; i < req.Concurrency; i++ {
			s, err := dial(ctx, cn)
			if err != nil {
				return nil, err
			}
			defer s.cl.Close()
			sessions <- s
		}
		op = func(ctx context.Context) error {
			s := <-sessions
			defer func() { sessions <- s }()
			_, _, err := s.cl.SendRequest("keepalive@openssh.com", true, nil)
			return err
		}
	case "ssh_handshake":
		if req.RatePerS < 1 || req.RatePerS > 10 {
			return nil, provider.Business("ssh_handshake needs rate_per_s between 1 and 10")
		}
		op = func(ctx context.Context) error {
			s, err := dial(ctx, cn)
			if err == nil {
				s.cl.Close()
			}
			return err
		}
	default:
		return nil, provider.Business("unknown workload %q", req.Workload)
	}
	return bench.Run(ctx, req, "tcp://"+cfg.addr, version, op)
}
