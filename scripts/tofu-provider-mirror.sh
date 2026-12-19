#!/usr/bin/env bash
# Build an OpenTofu filesystem provider mirror for the opentofu connection's plugin_dir
# (CAP-INT-015), from HashiCorp's release server, without any registry.
#
#   scripts/tofu-provider-mirror.sh DIR NAME VERSION [OS_ARCH]
#   scripts/tofu-provider-mirror.sh /var/lib/aetherion/tofu-mirror random 3.7.2
#
# The zip's SHA-256 must match the release's SHA256SUMS. When AETHER_HASHICORP_KEY names
# HashiCorp's public key file and gpg is installed, the SHA256SUMS signature is verified
# too; otherwise the script says the signature was not checked.
set -euo pipefail
dir=${1:?mirror directory} name=${2:?provider name, e.g. random} version=${3:?version} osarch=${4:-linux_amd64}
[[ $name =~ ^[a-z0-9-]+$ && $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $osarch =~ ^[a-z0-9]+_[a-z0-9]+$ ]] || { echo "invalid arguments" >&2; exit 2; }
base="https://releases.hashicorp.com/terraform-provider-$name/$version"
zip="terraform-provider-${name}_${version}_${osarch}.zip"
sums="terraform-provider-${name}_${version}_SHA256SUMS"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -sSfL -o "$tmp/$sums" "$base/$sums"
curl -sSfL -o "$tmp/$zip" "$base/$zip"
want=$(awk -v f="$zip" '$2 == f {print $1}' "$tmp/$sums")
got=$(sha256sum "$tmp/$zip" | cut -d' ' -f1)
[[ -n $want && $want == "$got" ]] || { echo "checksum mismatch for $zip" >&2; exit 1; }
if [[ -n ${AETHER_HASHICORP_KEY:-} ]] && command -v gpg >/dev/null; then
  curl -sSfL -o "$tmp/$sums.sig" "$base/$sums.sig"
  export GNUPGHOME="$tmp/gnupg"; mkdir -m 700 "$GNUPGHOME"
  gpg --quiet --import "$AETHER_HASHICORP_KEY"
  gpg --quiet --verify "$tmp/$sums.sig" "$tmp/$sums"
  echo "signature: verified"
else
  echo "signature: not checked (set AETHER_HASHICORP_KEY to HashiCorp's public key file)"
fi
dest="$dir/registry.opentofu.org/hashicorp/$name"
mkdir -p "$dest"
cp "$tmp/$zip" "$dest/$zip"
echo "mirrored registry.opentofu.org/hashicorp/$name $version ($osarch) sha256:$got into $dir"
