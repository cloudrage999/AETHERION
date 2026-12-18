package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/offline"
)

func usageOffline() {
	fmt.Fprintln(os.Stderr, `usage (works without a control plane; CAP-ADM-006, CAP-DPL-006):
  aeth offline keygen --out PREFIX                       write PREFIX.key (keep offline) and PREFIX.pub
  aeth offline build --version V --key KEY --out BUNDLE [--min-from V] [--notes TEXT]
        [--bin FILE,...] [--chart FILE,...] [--image REPO:TAG=OCI.tar,...]
  aeth offline verify BUNDLE --trust PUB [--installed V] [--allow-downgrade]
  aeth offline apply BUNDLE --trust PUB --dir DIR [--registry URL] [--registry-user U]
        [--allow-downgrade]                              registry password: AETH_REGISTRY_PASSWORD
  aeth offline rollback --dir DIR --to V
  aeth offline status --dir DIR`)
	os.Exit(2)
}

func split(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func trusted(f map[string]string) []ed25519.PublicKey {
	if f["trust"] == "" {
		die("--trust PUB is required: the public key(s) of the release signers")
	}
	b, err := os.ReadFile(f["trust"])
	check(err)
	keys, err := offline.ParsePublicKeys(b)
	check(err)
	return keys
}

func cmdOffline(args []string) {
	if len(args) == 0 {
		usageOffline()
	}
	f, pos := flagMap(args[1:], "allow-downgrade")
	switch args[0] {
	case "keygen":
		if f["out"] == "" {
			usageOffline()
		}
		priv, pub, err := offline.GenerateKey()
		check(err)
		check(os.WriteFile(f["out"]+".key", priv, 0o600))
		check(os.WriteFile(f["out"]+".pub", pub, 0o644))
		keys, _ := offline.ParsePublicKeys(pub)
		fmt.Printf("wrote %s.key (private, keep it offline) and %s.pub (key id %s)\n", f["out"], f["out"], offline.KeyID(keys[0]))
	case "build":
		if f["version"] == "" || f["key"] == "" || f["out"] == "" {
			usageOffline()
		}
		kb, err := os.ReadFile(f["key"])
		check(err)
		key, err := offline.ParsePrivateKey(kb)
		check(err)
		o := offline.BuildOptions{Version: f["version"], MinFromVersion: f["min-from"], Notes: f["notes"], Key: key}
		for _, p := range split(f["bin"]) {
			o.Files = append(o.Files, offline.Input{Src: p, Path: "bin/" + filepath.Base(p), Kind: "binary"})
		}
		for _, p := range split(f["chart"]) {
			o.Files = append(o.Files, offline.Input{Src: p, Path: "charts/" + filepath.Base(p), Kind: "chart"})
		}
		for _, im := range split(f["image"]) {
			ref, src, ok := strings.Cut(im, "=")
			if !ok {
				die("--image takes REPO:TAG=OCI.tar")
			}
			o.Images = append(o.Images, offline.ImageInput{Ref: ref, Src: src})
		}
		out, err := os.OpenFile(f["out"], os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
		check(err)
		m, err := offline.Build(out, o)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(f["out"])
			die("%v", err)
		}
		if jsonOut {
			printJSON(m)
			return
		}
		fmt.Printf("%s: aetherion %s, %d files, %d images, signed by %s\n", f["out"], m.Version, len(m.Files), len(m.Images), offline.KeyID(key.Public().(ed25519.PublicKey)))
	case "verify":
		if len(pos) != 1 {
			usageOffline()
		}
		v, err := offline.VerifyFile(pos[0], offline.Policy{Trusted: trusted(f), Installed: f["installed"], AllowDowngrade: f["allow-downgrade"] == "true"})
		check(err)
		if jsonOut {
			printJSON(v)
			return
		}
		fmt.Printf("verified: aetherion %s signed by %s; %d files, %d images\n", v.Manifest.Version, v.KeyID, len(v.Manifest.Files), len(v.Manifest.Images))
		for _, im := range v.Manifest.Images {
			fmt.Printf("  image %s %s (%s)\n", im.Ref, im.Digest, im.Platform)
		}
	case "apply":
		if len(pos) != 1 || f["dir"] == "" {
			usageOffline()
		}
		o := offline.ApplyOptions{Dir: f["dir"], Policy: offline.Policy{Trusted: trusted(f), Installed: offline.Installed(f["dir"]), AllowDowngrade: f["allow-downgrade"] == "true"}}
		if f["registry"] != "" {
			o.Registry = &offline.Registry{Base: f["registry"], User: f["registry-user"], Pass: os.Getenv("AETH_REGISTRY_PASSWORD"), HTTP: &http.Client{Timeout: 10 * time.Minute}}
		}
		a, err := offline.Apply(context.Background(), pos[0], o)
		check(err)
		if jsonOut {
			printJSON(a)
			return
		}
		fmt.Printf("installed aetherion %s in %s (previous: %s); %d images pushed\n", a.Version, a.Release, or(a.Previous, "none"), len(a.Images))
		fmt.Println("restart the services to run it; roll back with: aeth offline rollback --dir", f["dir"], "--to", or(a.Previous, "<version>"))
	case "rollback":
		if f["dir"] == "" || f["to"] == "" {
			usageOffline()
		}
		check(offline.Rollback(f["dir"], f["to"]))
		fmt.Printf("current is now %s; restart the services\n", f["to"])
	case "status":
		if f["dir"] == "" {
			usageOffline()
		}
		fmt.Printf("current: %s\n", or(offline.Installed(f["dir"]), "none"))
		ents, _ := os.ReadDir(filepath.Join(f["dir"], "releases"))
		for _, e := range ents {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				fmt.Println("installed:", e.Name())
			}
		}
	default:
		usageOffline()
	}
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
