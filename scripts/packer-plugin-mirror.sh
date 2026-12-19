#!/usr/bin/env bash
# Install Packer and a Packer plugin from HashiCorp's release server, checked against the
# release SHA256SUMS, for the packer connection's plugin_dir (CAP-INT-017).
#
#   scripts/packer-plugin-mirror.sh BIN_DIR PLUGIN_DIR [PACKER_VERSION] [DOCKER_PLUGIN_VERSION]
#
# Prints the environment to use. Signatures are verified when AETHER_HASHICORP_KEY names
# HashiCorp's public key and gpg is installed.
set -euo pipefail
bin=${1:?bin dir} plugins=${2:?plugin dir} pv=${3:-1.16.3} dv=${4:-1.1.5}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fetch() { # product version file
  local base="https://releases.hashicorp.com/$1/$2" sums="$1_$2_SHA256SUMS"
  curl -sSfL -o "$tmp/$sums" "$base/$sums"
  curl -sSfL -o "$tmp/$3" "$base/$3"
  local want got
  want=$(awk -v f="$3" '$2 == f {print $1}' "$tmp/$sums"); got=$(sha256sum "$tmp/$3" | cut -d' ' -f1)
  [[ -n $want && $want == "$got" ]] || { echo "checksum mismatch for $3" >&2; exit 1; }
  if [[ -n ${AETHER_HASHICORP_KEY:-} ]] && command -v gpg >/dev/null; then
    curl -sSfL -o "$tmp/$sums.sig" "$base/$sums.sig"
    GNUPGHOME="$tmp/gnupg" bash -c 'mkdir -m 700 "$GNUPGHOME"; gpg --quiet --import "$0"; gpg --quiet --verify "$1" "$2"' "$AETHER_HASHICORP_KEY" "$tmp/$sums.sig" "$tmp/$sums"
    echo "$3: sha256 and signature verified" >&2
  else
    echo "$3: sha256 verified; signature not checked (set AETHER_HASHICORP_KEY)" >&2
  fi
}
fetch packer "$pv" "packer_${pv}_linux_amd64.zip"
fetch packer-plugin-docker "$dv" "packer-plugin-docker_${dv}_linux_amd64.zip"
mkdir -p "$bin" "$plugins"
unzip -oq "$tmp/packer_${pv}_linux_amd64.zip" packer -d "$bin"
unzip -oq "$tmp/packer-plugin-docker_${dv}_linux_amd64.zip" -d "$tmp/plugin"
CHECKPOINT_DISABLE=1 PACKER_PLUGIN_PATH="$plugins" "$bin/packer" plugins install --path "$tmp/plugin/packer-plugin-docker_v${dv}_x5.0_linux_amd64" github.com/hashicorp/docker >&2
echo "export AETHER_PACKER_BIN=$bin/packer AETHER_TEST_PACKER_PLUGINS=$plugins"
