package plugin

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"google.golang.org/grpc"

	"github.com/aetherion/aetherion/pkg/provider"
)

// SecretStore is what a secret-manager plugin implements: it returns the secret at a path of
// the external manager it fronts. Values are never logged by the host.
type SecretStore interface {
	Resolve(ctx context.Context, path string) (string, error)
}

// Plugins lists what one plugin process serves.
type Plugins struct {
	Provider    provider.Provider
	SecretStore SecretStore
}

// Serve runs the plugin until the host closes its stdin or stops it. It returns ErrNotPlugin
// when the process was not started by a host.
func Serve(p Plugins) error {
	return serve(p, ProtocolVersion, os.Stdout, os.Stdin)
}

func serve(p Plugins, version int, out io.Writer, in io.Reader) error {
	if os.Getenv(EnvMagic) != MagicValue {
		return ErrNotPlugin
	}
	dir := os.Getenv(EnvDir)
	if dir == "" {
		return fmt.Errorf("%s is not set", EnvDir)
	}
	sock := filepath.Join(dir, "plugin.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	_ = os.Chmod(sock, 0o600)
	s := grpc.NewServer(grpc.MaxRecvMsgSize(64 << 20))
	var services []string
	if p.Provider != nil {
		s.RegisterService(&providerDesc, &providerServer{p: p.Provider})
		services = append(services, ProviderService)
	}
	if p.SecretStore != nil {
		s.RegisterService(&secretDesc, &secretServer{s: p.SecretStore})
		services = append(services, SecretStoreService)
	}
	if len(services) == 0 {
		return fmt.Errorf("the plugin serves nothing")
	}
	go func() {
		// The host closes stdin (or exits) to stop the plugin.
		_, _ = io.Copy(io.Discard, in)
		s.GracefulStop()
	}()
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
		<-ch
		s.Stop()
	}()
	if _, err := fmt.Fprintf(out, "AETHER_PLUGIN|%d|unix|%s|%s\n", version, sock, strings.Join(services, ",")); err != nil {
		return err
	}
	return s.Serve(l)
}

// ---- Provider service ----

type providerServer struct{ p provider.Provider }

type providerAPI interface {
	describe(context.Context, *empty) (*provider.Capabilities, error)
	validateConfig(context.Context, *configMsg) (*empty, error)
	health(context.Context, *connMsg) (*empty, error)
	discover(context.Context, *connMsg) (*provider.Observation, error)
	plan(context.Context, *changeMsg) (*provider.Plan, error)
	apply(context.Context, *changeMsg) (*provider.ApplyResult, error)
	verify(context.Context, *changeMsg) (*provider.VerifyResult, error)
}

func conn(c provider.Connection, secret string) provider.Connection {
	c.Secret = secret
	return c
}

func (s *providerServer) describe(ctx context.Context, _ *empty) (*provider.Capabilities, error) {
	c := s.p.Describe()
	return &c, nil
}
func (s *providerServer) validateConfig(ctx context.Context, m *configMsg) (*empty, error) {
	return &empty{}, toStatus(s.p.ValidateConfig(m.Config))
}
func (s *providerServer) health(ctx context.Context, m *connMsg) (*empty, error) {
	return &empty{}, toStatus(s.p.Health(ctx, conn(m.Connection, m.Secret)))
}
func (s *providerServer) discover(ctx context.Context, m *connMsg) (*provider.Observation, error) {
	o, err := s.p.Discover(ctx, conn(m.Connection, m.Secret))
	return o, toStatus(err)
}
func (s *providerServer) plan(ctx context.Context, m *changeMsg) (*provider.Plan, error) {
	o, err := s.p.Plan(ctx, conn(m.Connection, m.Secret), m.Request)
	return o, toStatus(err)
}
func (s *providerServer) apply(ctx context.Context, m *changeMsg) (*provider.ApplyResult, error) {
	o, err := s.p.Apply(ctx, conn(m.Connection, m.Secret), m.Request)
	return o, toStatus(err)
}
func (s *providerServer) verify(ctx context.Context, m *changeMsg) (*provider.VerifyResult, error) {
	o, err := s.p.Verify(ctx, conn(m.Connection, m.Secret), m.Request)
	return o, toStatus(err)
}

// unary builds a method handler for a typed function.
func unary[Req any, Resp any](name string, f func(providerAPI, context.Context, *Req) (*Resp, error)) grpc.MethodDesc {
	return grpc.MethodDesc{MethodName: name, Handler: func(srv any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
		in := new(Req)
		if err := dec(in); err != nil {
			return nil, err
		}
		return f(srv.(providerAPI), ctx, in)
	}}
}

var providerDesc = grpc.ServiceDesc{
	ServiceName: ProviderService,
	HandlerType: (*providerAPI)(nil),
	Methods: []grpc.MethodDesc{
		unary("Describe", providerAPI.describe),
		unary("ValidateConfig", providerAPI.validateConfig),
		unary("Health", providerAPI.health),
		unary("Discover", providerAPI.discover),
		unary("Plan", providerAPI.plan),
		unary("Apply", providerAPI.apply),
		unary("Verify", providerAPI.verify),
	},
}

// ---- SecretStore service ----

type secretServer struct{ s SecretStore }

type secretAPI interface {
	resolve(context.Context, *resolveMsg) (*secretMsg, error)
}

func (s *secretServer) resolve(ctx context.Context, m *resolveMsg) (*secretMsg, error) {
	v, err := s.s.Resolve(ctx, m.Path)
	if err != nil {
		return nil, toStatus(err)
	}
	return &secretMsg{Value: v}, nil
}

var secretDesc = grpc.ServiceDesc{
	ServiceName: SecretStoreService,
	HandlerType: (*secretAPI)(nil),
	Methods: []grpc.MethodDesc{{MethodName: "Resolve", Handler: func(srv any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
		in := new(resolveMsg)
		if err := dec(in); err != nil {
			return nil, err
		}
		return srv.(secretAPI).resolve(ctx, in)
	}}},
}
