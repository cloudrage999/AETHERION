// Package forward is a minimal TCP forwarder. The worker image runs it as the only bridge
// between a developer workspace on an internal (egress-less) network and the published port
// (CAP-DEV-007): the workspace can answer connections but cannot open any.
package forward

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

// Serve accepts on ln and copies each connection to target until ctx ends.
func Serve(ctx context.Context, ln net.Listener, target string) error {
	go func() { <-ctx.Done(); ln.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			pipe(ctx, c, target)
		}()
	}
}

func pipe(ctx context.Context, c net.Conn, target string) {
	defer c.Close()
	d := net.Dialer{Timeout: 10 * time.Second}
	u, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return
	}
	defer u.Close()
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(u, c)
	go cp(c, u)
	select {
	case <-done:
		<-done
	case <-ctx.Done():
	}
}
