package workspace

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Dev Containers (CAP-DEV-003). A workspace can be created from a devcontainer.json: the
// IDE then runs inside the project's image, as its declared user, with the
// postCreateCommand run once. Only image-based configurations are applied; anything that
// would build on the host or widen the container's privileges is refused, and fields that
// change nothing here are reported as ignored.

var (
	dcUserRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	dcFolderRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)
	dcEnvRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	dcImageRe  = regexp.MustCompile(`^[a-z0-9]+([._/:@-][a-zA-Z0-9_.-]+)*$`)
)

// refused are keys whose effect the platform will not apply, with the reason.
var refused = map[string]string{
	"build":             "building images on the workspace host is not supported; publish the image and use \"image\"",
	"dockerFile":        "building images on the workspace host is not supported; publish the image and use \"image\"",
	"dockerfile":        "building images on the workspace host is not supported; publish the image and use \"image\"",
	"dockerComposeFile": "Compose-based dev containers are not supported",
	"features":          "features install software at build time; bake them into the image",
	"privileged":        "workspaces never run privileged",
	"capAdd":            "workspaces run with no capabilities",
	"securityOpt":       "workspaces run with the platform's security options",
	"runArgs":           "extra docker run arguments are not accepted",
	"mounts":            "host mounts are not accepted; the workspace folder is the only volume",
	"workspaceMount":    "the workspace folder is always the workspace's own volume",
	"initializeCommand": "initializeCommand runs on the host and is not supported",
}

// applied are keys that are honoured (some only partly, as documented).
var applied = map[string]bool{"name": true, "image": true, "remoteUser": true, "containerUser": true, "workspaceFolder": true,
	"containerEnv": true, "remoteEnv": true, "postCreateCommand": true}

// DevContainerResult is the parsed configuration with what was ignored.
type DevContainerResult struct {
	Config  provider.DevContainer `json:"config"`
	Ignored []string              `json:"ignored,omitempty"`
}

// stripJSONC removes // and /* */ comments and trailing commas outside strings.
func stripJSONC(in []byte) []byte {
	var out []byte
	inStr, esc := false, false
	for i := 0; i < len(in); i++ {
		ch := in[i]
		if inStr {
			out = append(out, ch)
			switch {
			case esc:
				esc = false
			case ch == '\\':
				esc = true
			case ch == '"':
				inStr = false
			}
			continue
		}
		switch {
		case ch == '"':
			inStr = true
			out = append(out, ch)
		case ch == '/' && i+1 < len(in) && in[i+1] == '/':
			for i < len(in) && in[i] != '\n' {
				i++
			}
			out = append(out, '\n')
		case ch == '/' && i+1 < len(in) && in[i+1] == '*':
			i += 2
			for i+1 < len(in) && !(in[i] == '*' && in[i+1] == '/') {
				i++
			}
			i++
		case ch == ']' || ch == '}':
			j := len(out) - 1
			for j >= 0 && (out[j] == ' ' || out[j] == '\n' || out[j] == '\t' || out[j] == '\r') {
				j--
			}
			if j >= 0 && out[j] == ',' {
				out = append(out[:j], out[j+1:]...)
			}
			out = append(out, ch)
		default:
			out = append(out, ch)
		}
	}
	return out
}

// shellQuote quotes one word for sh.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// ParseDevContainer validates a devcontainer.json (JSON with comments) against the
// organization's image allowlist.
func ParseDevContainer(raw []byte, allowed []string) (*DevContainerResult, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(stripJSONC(raw), &doc); err != nil {
		return nil, bad("devcontainer is not valid JSON: %v", err)
	}
	res := &DevContainerResult{}
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if why, ok := refused[k]; ok {
			return nil, bad("devcontainer %s: %s", k, why)
		}
		if !applied[k] {
			res.Ignored = append(res.Ignored, k)
		}
	}
	str := func(k string) (string, error) {
		var v string
		if raw, ok := doc[k]; ok {
			if err := json.Unmarshal(raw, &v); err != nil {
				return "", bad("devcontainer %s must be a string", k)
			}
		}
		return v, nil
	}
	dc := &res.Config
	var err error
	if dc.Image, err = str("image"); err != nil {
		return nil, err
	}
	if dc.Image == "" {
		return nil, bad("devcontainer image is required")
	}
	if !dcImageRe.MatchString(dc.Image) || len(dc.Image) > 300 {
		return nil, bad("devcontainer image is not a valid reference")
	}
	ok := false
	for _, p := range allowed {
		if p != "" && strings.HasPrefix(dc.Image, p) {
			ok = true
		}
	}
	if !ok {
		return nil, &Error{403, fmt.Sprintf("image %s is not in the organization's dev container allowlist", dc.Image)}
	}
	if dc.User, err = str("remoteUser"); err != nil {
		return nil, err
	}
	if dc.User == "" {
		if dc.User, err = str("containerUser"); err != nil {
			return nil, err
		}
	}
	if dc.User != "" && !dcUserRe.MatchString(dc.User) {
		return nil, bad("devcontainer remoteUser must be a user name")
	}
	if dc.WorkspaceFolder, err = str("workspaceFolder"); err != nil {
		return nil, err
	}
	if dc.WorkspaceFolder == "" {
		dc.WorkspaceFolder = "/workspaces/project"
	}
	if !dcFolderRe.MatchString(dc.WorkspaceFolder) || strings.Contains(dc.WorkspaceFolder, "..") || strings.Contains(dc.WorkspaceFolder, "${") {
		return nil, bad("devcontainer workspaceFolder must be an absolute path without variables")
	}
	for _, k := range []string{"containerEnv", "remoteEnv"} {
		raw, ok := doc[k]
		if !ok {
			continue
		}
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, bad("devcontainer %s must map names to strings", k)
		}
		for name, v := range m {
			if !dcEnvRe.MatchString(name) || strings.HasPrefix(name, "AETH_") || len(v) > 4096 {
				return nil, bad("devcontainer %s: invalid variable %q", k, name)
			}
			if dc.Env == nil {
				dc.Env = map[string]string{}
			}
			dc.Env[name] = v
		}
	}
	if raw, ok := doc["postCreateCommand"]; ok {
		var s string
		var arr []string
		var obj map[string]json.RawMessage
		switch {
		case json.Unmarshal(raw, &s) == nil:
			dc.PostCreate = s
		case json.Unmarshal(raw, &arr) == nil:
			q := make([]string, len(arr))
			for i, a := range arr {
				q[i] = shellQuote(a)
			}
			dc.PostCreate = strings.Join(q, " ")
		case json.Unmarshal(raw, &obj) == nil:
			return nil, bad("devcontainer postCreateCommand: the parallel (object) form is not supported")
		default:
			return nil, bad("devcontainer postCreateCommand must be a string or an array")
		}
		if len(dc.PostCreate) > 8192 {
			return nil, bad("devcontainer postCreateCommand is too long")
		}
	}
	return res, nil
}
