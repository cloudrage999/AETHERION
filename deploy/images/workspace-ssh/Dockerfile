# SSH workspace image (CAP-DEV-009): desktop IDEs (VS Code Remote-SSH, JetBrains Gateway,
# CLion, IntelliJ, Visual Studio's Linux targets, Qt Creator) and terminals connect over SSH.
# sshd runs as the unprivileged "workspace" user (uid 1000), so the container needs no
# capabilities. The host key and the authorized keys come from the platform at start.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server git ca-certificates curl less nano build-essential gdb cmake rsync tar procps \
 && rm -rf /var/lib/apt/lists/* \
 && userdel -r ubuntu 2>/dev/null; useradd -m -u 1000 -d /home/workspace -s /bin/bash workspace \
 && mkdir -p /home/workspace && chown workspace:workspace /home/workspace
COPY sshd_config /etc/aetherion/sshd_config
COPY entrypoint.sh /usr/local/bin/aeth-ssh-entrypoint
USER workspace
WORKDIR /home/workspace
EXPOSE 2222
ENTRYPOINT ["/usr/local/bin/aeth-ssh-entrypoint"]
