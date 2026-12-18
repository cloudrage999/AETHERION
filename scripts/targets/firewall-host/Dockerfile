# Test target for the nftables provider: OpenSSH on 2227, nftables, and a TCP listener on 28080
# that firewall policies open and close. Run with --cap-add NET_ADMIN on its own network
# namespace (never the host's): the provider changes this container's firewall only.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server nftables python3 sudo \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash aeth && echo 'aeth ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/aeth \
 && sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication no/; s/^#\?Port .*/Port 2227/' /etc/ssh/sshd_config \
 && ssh-keygen -A
CMD ["sh", "-c", "mkdir -p /home/aeth/.ssh && echo \"$PUBLIC_KEY\" > /home/aeth/.ssh/authorized_keys && chown -R aeth /home/aeth/.ssh && chmod 600 /home/aeth/.ssh/authorized_keys && (python3 -m http.server 28080 --directory /tmp >/dev/null 2>&1 &) && exec /usr/sbin/sshd -D -e"]
