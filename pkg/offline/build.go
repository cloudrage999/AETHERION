package offline

import (
	"archive/tar"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"syscall"
	"time"
)

// Input is a file to put into a bundle.
type Input struct {
	Src  string // local file
	Path string // payload path, for example bin/aetherd
	Kind string // binary | chart | other
}

// ImageInput is an image exported as an OCI layout tar (docker save, skopeo copy oci-archive:).
type ImageInput struct {
	Ref string // repository:tag it is pushed as, for example aetherion/aetherd:1.4.0
	Src string
}

// BuildOptions describe a bundle.
type BuildOptions struct {
	Version, MinFromVersion, Notes string
	Files                          []Input
	Images                         []ImageInput
	Key                            ed25519.PrivateKey
	Now                            func() time.Time
}

func hashFile(p string) (string, int64, os.FileMode, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", 0, 0, err
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, st.Mode(), err
}

// Build writes a signed bundle to w.
func Build(w io.Writer, o BuildOptions) (*Manifest, error) {
	now := time.Now().UTC()
	if o.Now != nil {
		now = o.Now().UTC()
	}
	m := &Manifest{Format: Format, Product: Product, Version: o.Version, MinFromVersion: o.MinFromVersion, CreatedAt: now.Truncate(time.Second), Notes: o.Notes}
	srcs := map[string]string{}
	add := func(src, p, kind string) error {
		sum, n, mode, err := hashFile(src)
		if err != nil {
			return err
		}
		perm := int64(0o644)
		if kind == "binary" || mode&0o111 != 0 {
			perm = 0o755
		}
		m.Files = append(m.Files, File{Path: p, Kind: kind, SHA256: sum, Size: n, Mode: perm})
		srcs[p] = src
		return nil
	}
	for _, in := range o.Files {
		if err := add(in.Src, in.Path, in.Kind); err != nil {
			return nil, err
		}
	}
	for _, im := range o.Images {
		dir, err := os.MkdirTemp("", "aeth-oci-*")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		if err := unpackOCI(im.Src, dir); err != nil {
			return nil, fmt.Errorf("%s: %w", im.Ref, err)
		}
		oi, err := resolveOCI(dir)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", im.Ref, err)
		}
		p := "images/" + path.Base(filepath.ToSlash(im.Src))
		if err := add(im.Src, p, "image"); err != nil {
			return nil, err
		}
		m.Images = append(m.Images, Image{Ref: im.Ref, Path: p, Digest: oi.digest, MediaType: oi.mediaType, Platform: oi.platform})
	}
	if err := m.check(); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	sig, _ := json.Marshal(signature{KeyID: KeyID(o.Key.Public().(ed25519.PublicKey)), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(o.Key, raw))})
	tw := tar.NewWriter(w)
	for _, e := range []struct {
		n string
		b []byte
	}{{"manifest.json", raw}, {"manifest.sig", sig}} {
		if err := tw.WriteHeader(&tar.Header{Name: e.n, Size: int64(len(e.b)), Mode: 0o644, ModTime: m.CreatedAt}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(e.b); err != nil {
			return nil, err
		}
	}
	for _, f := range m.Files {
		if err := tw.WriteHeader(&tar.Header{Name: "payload/" + f.Path, Size: f.Size, Mode: f.Mode, ModTime: m.CreatedAt}); err != nil {
			return nil, err
		}
		src, err := os.Open(srcs[f.Path])
		if err != nil {
			return nil, err
		}
		_, err = io.Copy(tw, io.LimitReader(src, f.Size))
		src.Close()
		if err != nil {
			return nil, err
		}
	}
	return m, tw.Close()
}

// ApplyOptions control installation.
type ApplyOptions struct {
	Policy   Policy
	Dir      string    // installation root: releases/<version>, current -> releases/<version>
	Registry *Registry // nil: images are not pushed
}

// Applied reports an installation.
type Applied struct {
	Version  string   `json:"version"`
	Previous string   `json:"previous,omitempty"`
	Release  string   `json:"release_dir"`
	Images   []string `json:"images_pushed"`
	KeyID    string   `json:"key_id"`
}

// Apply verifies the bundle while extracting it into a staging directory, then pushes its
// images and switches the current release. Nothing changes unless verification passed.
func Apply(ctx context.Context, bundle string, o ApplyOptions) (*Applied, error) {
	f, err := os.Open(bundle)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rel := filepath.Join(o.Dir, "releases")
	if err := os.MkdirAll(rel, 0o755); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(rel, ".staging-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	v, err := Verify(f, o.Policy, func(fl File, rd io.Reader) error {
		p := filepath.Join(stage, filepath.FromSlash(fl.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_EXCL, os.FileMode(fl.Mode&0o755))
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, rd); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
	if err != nil {
		return nil, err
	}
	out := &Applied{Version: v.Manifest.Version, KeyID: v.KeyID, Images: []string{}}
	if o.Registry != nil {
		for _, im := range v.Manifest.Images {
			dir, err := os.MkdirTemp("", "aeth-oci-*")
			if err != nil {
				return nil, err
			}
			err = func() error {
				defer os.RemoveAll(dir)
				if err := unpackOCI(filepath.Join(stage, filepath.FromSlash(im.Path)), dir); err != nil {
					return err
				}
				oi, err := resolveOCI(dir)
				if err != nil {
					return err
				}
				if oi.digest != im.Digest {
					return reject("image %s resolves to %s, the manifest signed %s", im.Ref, oi.digest, im.Digest)
				}
				return o.Registry.push(ctx, oi, im.Ref)
			}()
			if err != nil {
				return nil, fmt.Errorf("pushing %s: %w", im.Ref, err)
			}
			out.Images = append(out.Images, im.Ref+"@"+im.Digest)
		}
	}
	if err := os.WriteFile(filepath.Join(stage, "BUNDLE-MANIFEST.json"), mustJSON(v), 0o644); err != nil {
		return nil, err
	}
	if err := syncTree(stage); err != nil { // the switch below must not reach the disk before the files
		return nil, err
	}
	target := filepath.Join(rel, v.Manifest.Version)
	if _, err := os.Stat(target); err == nil {
		// A reinstall (allowed only with allow_downgrade), perhaps of the live release. It is moved
		// aside and comes back if the new copy cannot take its place.
		old, err := os.MkdirTemp(rel, ".replaced-")
		if err != nil {
			return nil, err
		}
		kept := filepath.Join(old, v.Manifest.Version)
		if err := os.Rename(target, kept); err != nil {
			_ = os.Remove(old)
			return nil, err
		}
		if err := os.Rename(stage, target); err != nil {
			return nil, errors.Join(err, os.Rename(kept, target), os.Remove(old))
		}
		defer os.RemoveAll(old)
	} else if err := os.Rename(stage, target); err != nil {
		return nil, err
	}
	cur := filepath.Join(o.Dir, "current")
	if prev, err := os.Readlink(cur); err == nil {
		out.Previous = filepath.Base(prev)
	}
	tmp := cur + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(filepath.Join("releases", v.Manifest.Version), tmp); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, cur); err != nil {
		return nil, err
	}
	if err := errors.Join(syncPath(rel), syncPath(o.Dir)); err != nil {
		return nil, err
	}
	out.Release = target
	return out, nil
}

// syncTree flushes every file and directory under dir to disk.
func syncTree(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || (!d.IsDir() && !d.Type().IsRegular()) {
			return err
		}
		return syncPath(p)
	})
}

func syncPath(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	err = f.Sync()
	if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) {
		err = nil // some file systems cannot flush a directory
	}
	return errors.Join(err, f.Close())
}

// Rollback points current back at an installed release.
func Rollback(dir, version string) error {
	if _, err := os.Stat(filepath.Join(dir, "releases", version, "BUNDLE-MANIFEST.json")); err != nil {
		return fmt.Errorf("release %s is not installed", version)
	}
	cur := filepath.Join(dir, "current")
	tmp := cur + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(filepath.Join("releases", version), tmp); err != nil {
		return err
	}
	return os.Rename(tmp, cur)
}

// Installed returns the version current points at ("" when none).
func Installed(dir string) string {
	p, err := os.Readlink(filepath.Join(dir, "current"))
	if err != nil {
		return ""
	}
	return filepath.Base(p)
}

func mustJSON(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}
