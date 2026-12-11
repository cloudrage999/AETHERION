# Test target for the Ansible provider: OpenSSH with Python 3 (Ansible modules need it) and a
# user "aeth" that logs in only with the key passed at run time.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server python3 sudo \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash aeth && echo 'aeth ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/aeth \
 && sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication no/; s/^#\?Port .*/Port 2223/; s/^#\?ListenAddress 0.0.0.0/ListenAddress 127.0.0.1/' /etc/ssh/sshd_config \
 && ssh-keygen -A
CMD ["sh", "-c", "mkdir -p /home/aeth/.ssh && echo \"$PUBLIC_KEY\" > /home/aeth/.ssh/authorized_keys && chown -R aeth /home/aeth/.ssh && chmod 600 /home/aeth/.ssh/authorized_keys && exec /usr/sbin/sshd -D -e"]
