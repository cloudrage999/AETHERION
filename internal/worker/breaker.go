package worker

import (
	"sync"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Breaker is a per-connection circuit breaker (CAP-REL-001). After Threshold consecutive
// failures that indicate the target is unreachable or overloaded, the circuit opens for
// Cooldown: jobs for that connection fail fast as transient with a retry delay instead of
// piling more load on a struggling system. After the cooldown one probe is let through;
// its success closes the circuit, its failure re-opens it.
type Breaker struct {
	Threshold int
	Cooldown  time.Duration
	now       func() time.Time
	mu        sync.Mutex
	state     map[string]*circuit
}

type circuit struct {
	failures  int
	openUntil time.Time
	probing   bool
}

// NewBreaker returns a breaker with the given limits.
func NewBreaker(threshold int, cooldown time.Duration) *Breaker {
	return &Breaker{Threshold: threshold, Cooldown: cooldown, now: time.Now, state: map[string]*circuit{}}
}

// Allow reports whether a job for key may run, and if not, how long until it may.
func (b *Breaker) Allow(key string) (bool, time.Duration) {
	if b == nil || key == "" {
		return true, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.state[key]
	if c == nil || c.openUntil.IsZero() {
		return true, 0
	}
	if now := b.now(); now.Before(c.openUntil) {
		return false, c.openUntil.Sub(now)
	}
	if c.probing {
		return false, b.Cooldown / 4
	}
	c.probing = true // half-open: one probe
	return true, 0
}

// counts reports whether err says something about the target's availability.
func counts(err error) bool {
	n := provider.Normalize(err)
	return n.Class == provider.ClassTransient && (n.Code == provider.CodeUnavailable || n.Code == provider.CodeTimeout || n.Code == provider.CodeRateLimited)
}

// Record updates the circuit for key with a job outcome.
func (b *Breaker) Record(key string, err error) {
	if b == nil || key == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.state[key]
	if c == nil {
		c = &circuit{}
		b.state[key] = c
	}
	if err == nil || !counts(err) {
		if err == nil || c.probing {
			*c = circuit{}
		}
		return
	}
	c.failures++
	if c.probing || c.failures >= b.Threshold {
		c.openUntil = b.now().Add(b.Cooldown)
		c.probing = false
	}
}

// Open lists the keys whose circuit is currently open.
func (b *Breaker) Open() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for k, c := range b.state {
		if !c.openUntil.IsZero() && b.now().Before(c.openUntil) {
			out = append(out, k)
		}
	}
	return out
}
