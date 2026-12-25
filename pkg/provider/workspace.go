package provider

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/pem"
	"strings"

	"golang.org/x/crypto/ssh"
)

// WorkspaceHost is implemented by providers that can host browser-IDE developer workspaces
// (CAP-DEV-002..007, CAP-DEV-010). The control plane decides; the host only executes.
type WorkspaceHost interface {
	Workspace(ctx context.Context, c Connection, req WorkspaceRequest) (*WorkspaceState, error)
}

// Workspace actions.
const (
	WSEnsure   = "ensure"   // create if missing, start if stopped; idempotent
	WSStop     = "stop"     // stop the containers, keep the home volume
	WSDelete   = "delete"   // remove containers and the home volume
	WSStatus   = "status"   // read state and forwarder traffic counters
	WSSnapshot = "snapshot" // copy the home volume to a snapshot volume
	WSDropSnap = "drop_snapshot"
)

// WorkspaceRequest is one action on one workspace.
type WorkspaceRequest struct {
	Action string `json:"action"`
	// Name is the stable workspace name; containers and volumes derive from it.
	Name string `json:"name"`
	// IDE is openvscode or code-server; Image is the resolved image.
	IDE   string `json:"ide"`
	Image string `json:"image"`
	// Token is the access token (OpenVSCode connection token, code-server password). It is
	// brokered to the worker per job and never stored in the job.
	Token    string  `json:"-"`
	CPUs     float64 `json:"cpus"`
	MemoryMB int     `json:"memory_mb"`
	// AllowEgress attaches the workspace to a routed network; otherwise it sits on an internal
	// network with no route out and a forwarder publishes its port.
	AllowEgress    bool   `json:"allow_egress"`
	BindAddress    string `json:"bind_address"`
	ForwarderImage string `json:"forwarder_image"`
	HelperImage    string `json:"helper_image"`
	// FromVolume seeds a new home volume (a snapshot) on creation.
	FromVolume string `json:"from_volume,omitempty"`
	// Snapshot names the snapshot volume for snapshot and drop_snapshot.
	Snapshot string `json:"snapshot,omitempty"`
	// DevContainer, when set, runs the workspace in the project's dev container image with the
	// IDE server mounted read-only from Image (CAP-DEV-003).
	DevContainer *DevContainer `json:"devcontainer,omitempty"`
	// SSHKeys are the owner's public keys (authorized_keys lines) for the ssh IDE kind
	// (CAP-DEV-009). Public keys, not secrets.
	SSHKeys []string `json:"ssh_keys,omitempty"`
}

// DevContainer is the validated subset of a devcontainer.json that a host applies.
type DevContainer struct {
	Image           string            `json:"image"`
	User            string            `json:"user,omitempty"`
	WorkspaceFolder string            `json:"workspace_folder"`
	Env             map[string]string `json:"env,omitempty"`
	PostCreate      string            `json:"post_create,omitempty"`
}

// WorkspaceState is what the host reports.
type WorkspaceState struct {
	State      string `json:"state"` // running | stopped | absent
	HostPort   int    `json:"host_port,omitempty"`
	HomeVolume string `json:"home_volume,omitempty"`
	// TrafficBytes is the forwarder's received plus sent bytes, for idle detection.
	TrafficBytes int64  `json:"traffic_bytes"`
	Snapshot     string `json:"snapshot,omitempty"`
	SizeBytes    int64  `json:"size_bytes,omitempty"`
	Detail       string `json:"detail,omitempty"`
}

// WorkspaceSSHHostKey derives an SSH workspace's ed25519 host key from its access token, so the
// worker can hand it to sshd and the control plane can publish the matching known_hosts entry
// without storing another secret. It returns the private key (OpenSSH PEM) and the public key
// in authorized_keys form.
func WorkspaceSSHHostKey(token string) (privatePEM string, public string, err error) {
	seed := sha256.Sum256([]byte("aetherion-workspace-ssh-host-key\x00" + token))
	priv := ed25519.NewKeyFromSeed(seed[:])
	blk, err := ssh.MarshalPrivateKey(priv, "aetherion-workspace")
	if err != nil {
		return "", "", err
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(blk)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), nil
}
