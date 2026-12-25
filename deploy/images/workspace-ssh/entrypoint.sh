#!/bin/sh
# The platform passes the host key and the owner's public keys in the environment; they are
# written to a private directory outside the home volume and removed from the environment.
set -eu
umask 077
mkdir -p /tmp/aeth-ssh
printf '%s\n' "${AETH_SSH_HOST_KEY:?host key missing}" > /tmp/aeth-ssh/host_key
printf '%s\n' "${AETH_SSH_AUTHORIZED_KEYS:?no authorized keys}" > /tmp/aeth-ssh/authorized_keys
unset AETH_SSH_HOST_KEY AETH_SSH_AUTHORIZED_KEYS
exec /usr/sbin/sshd -D -e -f /etc/aetherion/sshd_config
