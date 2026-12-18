// Package plugin runs providers and secret stores as separate processes that speak a versioned
// gRPC protocol (CAP-PRV-005, CAP-SEC-015).
//
// A plugin is an executable installed by the operator. The host starts it with an empty
// environment except for the handshake variables, so it inherits none of the host's credentials;
// the plugin creates a Unix socket in a private directory the host gives it and prints one
// handshake line on stdout:
//
//	AETHER_PLUGIN|<protocol>|unix|<socket path>|<service>[,<service>]
//
// The host refuses a protocol version it does not speak, connects over gRPC, and kills the
// process when it is closed. If the process dies, the next call starts it again.
//
// Messages are JSON (gRPC content subtype "json"), so plugins need no generated code. The
// services are aetherion.plugin.v1.Provider (Describe, ValidateConfig, Health, Discover, Plan,
// Apply, Verify, with provider.* types) and aetherion.plugin.v1.SecretStore (Resolve). Provider
// errors keep their class and normalized code across the process boundary.
package plugin

import (
	"encoding/json"
	"errors"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"

	"github.com/aetherion/aetherion/pkg/provider"
)

// ProtocolVersion is the plugin protocol this package speaks.
const ProtocolVersion = 1

// Service names. The version is part of the name, so an incompatible change is a new service.
const (
	ProviderService    = "aetherion.plugin.v1.Provider"
	SecretStoreService = "aetherion.plugin.v1.SecretStore"
)

// Handshake environment variables set by the host.
const (
	EnvMagic = "AETHER_PLUGIN_MAGIC"
	EnvDir   = "AETHER_PLUGIN_DIR"
	// MagicValue only tells an executable it was started by a host; it is not a secret.
	MagicValue = "d6f1c8a2-aetherion-plugin"
)

// ErrNotPlugin is returned by Serve when the process was not started by a host.
var ErrNotPlugin = errors.New("this program is an AETHERION plugin; it is started by aetherd or aeth-worker, not by hand")

// jsonCodec is the gRPC codec for content subtype "json".
type jsonCodec struct{}

func (jsonCodec) Name() string { return "json" }

func (jsonCodec) Marshal(v any) (mem.BufferSlice, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}

func (jsonCodec) Unmarshal(data mem.BufferSlice, v any) error {
	return json.Unmarshal(data.Materialize(), v)
}

func init() { encoding.RegisterCodecV2(jsonCodec{}) }

// Request and response messages.
type (
	configMsg struct {
		Config map[string]any `json:"config"`
	}
	connMsg struct {
		Connection provider.Connection `json:"connection"`
		Secret     string              `json:"secret,omitempty"` // Connection.Secret is not serialized by provider
	}
	changeMsg struct {
		Connection provider.Connection    `json:"connection"`
		Secret     string                 `json:"secret,omitempty"`
		Request    provider.ChangeRequest `json:"request"`
	}
	empty      struct{}
	resolveMsg struct {
		Path string `json:"path"`
	}
	secretMsg struct {
		Value string `json:"value"`
	}
)

// errorInfo carries a provider error across the boundary in the status message.
type errorInfo struct {
	Class string `json:"class"`
	Code  string `json:"code,omitempty"`
	Msg   string `json:"msg"`
}

func toStatus(err error) error {
	if err == nil {
		return nil
	}
	var pe *provider.Error
	info := errorInfo{Class: provider.ClassPermanent, Msg: err.Error()}
	c := codes.Unknown
	if errors.As(err, &pe) {
		info = errorInfo{Class: pe.Class, Code: pe.Code, Msg: pe.Error()}
	}
	switch info.Class {
	case provider.ClassTransient:
		c = codes.Unavailable
	case provider.ClassBusiness:
		c = codes.FailedPrecondition
	case provider.ClassPermanent:
		c = codes.InvalidArgument
	}
	b, _ := json.Marshal(info)
	return status.Error(c, string(b))
}

func fromStatus(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return provider.Transient("plugin call", err)
	}
	var info errorInfo
	if json.Unmarshal([]byte(st.Message()), &info) == nil && info.Class != "" {
		return &provider.Error{Class: info.Class, Code: info.Code, Msg: info.Msg}
	}
	switch st.Code() {
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
		return provider.Transient("plugin unavailable", err)
	}
	return provider.Permanent("plugin call failed", fmt.Errorf("%s", st.Message()))
}
