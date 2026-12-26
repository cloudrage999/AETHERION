#!/usr/bin/env bash
# Installs AETHERION on a Linux host from a release download (bare-metal and VM profiles,
# CAP-DPL-005 / CAP-DPL-004). Run as root.
#
#   install.sh --dist ./release --role control-plane          # aetherd
#   install.sh --dist ./release --role worker --workers 2     # aeth-worker@1 and @2
#   install.sh --dist ./release --role all
#
# --dist holds the release files: aetherd-linux-<arch>, aeth-worker-linux-<arch>,
# aetherion-web.tar.gz and SHA256SUMS (plus SHA256SUMS.sigstore.json). Every file is checked
# against SHA256SUMS before anything is installed; with cosign on the PATH the checksums'
# signature is verified too (--require-signature makes that mandatory).
# --root installs into another directory tree and skips users and systemctl (for images and tests).
set -euo pipefail

role="" dist="" root="/" workers=1 require_sig=0 run_systemctl=1
identity_re='^https://github.com/cloudrage999/aetherion/.github/workflows/release.yml@refs/tags/v'
while [ $# -gt 0 ]; do
  case "$1" in
    --role) role=$2; shift 2 ;;
    --dist) dist=$2; shift 2 ;;
    --root) root=$2; run_systemctl=0; shift 2 ;;
    --workers) workers=$2; shift 2 ;;
    --require-signature) require_sig=1; shift ;;
    --no-systemctl) run_systemctl=0; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
case "$role" in control-plane|worker|all) ;; *) echo "--role control-plane, worker or all" >&2; exit 2 ;; esac
[ -n "$dist" ] && [ -f "$dist/SHA256SUMS" ] || { echo "--dist must contain SHA256SUMS" >&2; exit 2; }
[[ "$workers" =~ ^[1-9][0-9]?$ ]] || { echo "--workers 1-99" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
arch=$(uname -m); case "$arch" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "unsupported architecture $arch" >&2; exit 1 ;; esac

need=()
[ "$role" != worker ] && need+=("aetherd-linux-$arch" aetherion-web.tar.gz)
[ "$role" != control-plane ] && need+=("aeth-worker-linux-$arch")

# 1. Verify before installing anything.
if [ -f "$dist/SHA256SUMS.sigstore.json" ] && command -v cosign >/dev/null; then
  cosign verify-blob --bundle "$dist/SHA256SUMS.sigstore.json" --certificate-identity-regexp "$identity_re" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$dist/SHA256SUMS" >&2
  echo "signature of SHA256SUMS verified" >&2
elif [ "$require_sig" = 1 ]; then
  echo "--require-signature: cosign and SHA256SUMS.sigstore.json are needed" >&2; exit 1
else
  echo "warning: the signature of SHA256SUMS was not verified (no cosign or no bundle)" >&2
fi
for f in "${need[@]}"; do
  line=$(grep -E "  \*?$f\$" "$dist/SHA256SUMS" || true)
  [ -n "$line" ] || { echo "$f is not listed in SHA256SUMS" >&2; exit 1; }
  (cd "$dist" && echo "$line" | sha256sum -c --quiet -) || { echo "checksum mismatch for $f: refusing to install" >&2; exit 1; }
done

# 2. Users (system accounts without a shell or home).
if [ "$root" = / ]; then
  for u in aetherion aetherion-worker; do
    id "$u" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$u"
  done
fi

# 3. Files.
r=${root%/}
install -d -m 0755 "$r/usr/local/bin" "$r/etc/systemd/system" "$r/etc/aetherion"
install -d -m 0700 "$r/etc/aetherion/credentials"
if [ "$role" != worker ]; then
  install -m 0755 "$dist/aetherd-linux-$arch" "$r/usr/local/bin/aetherd"
  rm -rf "$r/usr/local/share/aetherion/web" && install -d -m 0755 "$r/usr/local/share/aetherion/web"
  tar -xzf "$dist/aetherion-web.tar.gz" -C "$r/usr/local/share/aetherion/web" --no-same-owner
  install -m 0644 "$here/aetherd.service" "$r/etc/systemd/system/aetherd.service"
  [ -f "$r/etc/aetherion/aetherd.env" ] || install -m 0644 "$here/aetherd.env.example" "$r/etc/aetherion/aetherd.env"
fi
if [ "$role" != control-plane ]; then
  install -m 0755 "$dist/aeth-worker-linux-$arch" "$r/usr/local/bin/aeth-worker"
  install -m 0644 "$here/aeth-worker@.service" "$r/etc/systemd/system/aeth-worker@.service"
  [ -f "$r/etc/aetherion/worker.env" ] || install -m 0644 "$here/worker.env.example" "$r/etc/aetherion/worker.env"
fi

# 4. Credentials: generated once when missing, never overwritten, never printed.
cred() { # name generator
  local p="$r/etc/aetherion/credentials/$1"
  [ -s "$p" ] && return 0
  (umask 077; eval "$2" > "$p")
  echo "created $p" >&2
}
gen_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
cred worker-token "gen_hex 32"
if [ "$role" != worker ]; then
  cred master-key "gen_hex 32"
  cred bootstrap-admin-password "gen_hex 12"
  [ -s "$r/etc/aetherion/credentials/database-url" ] || echo "next: write the PostgreSQL URL to /etc/aetherion/credentials/database-url (mode 0600)" >&2
fi
chmod 0600 "$r"/etc/aetherion/credentials/*

# 5. Services.
if [ "$run_systemctl" = 1 ]; then
  systemctl daemon-reload
  [ "$role" != worker ] && echo "start with: systemctl enable --now aetherd" >&2
  if [ "$role" != control-plane ]; then
    for i in $(seq 1 "$workers"); do systemctl enable "aeth-worker@$i" >/dev/null; done
    echo "start with: systemctl start aeth-worker@{1..$workers}" >&2
  fi
fi
echo "installed AETHERION ($role) into $root" >&2
