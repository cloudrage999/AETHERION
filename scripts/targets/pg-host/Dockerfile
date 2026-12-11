# Test target for the pgBackRest provider: PostgreSQL 16 with WAL archiving into a local
# pgBackRest repository, and OpenSSH on 127.0.0.1:2224 for a user "aeth" that may run
# pgbackrest as postgres and nothing else.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server sudo postgresql-16 pgbackrest \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd /var/lib/pgbackrest /var/log/pgbackrest /var/spool/pgbackrest \
 && chown postgres:postgres /var/lib/pgbackrest /var/log/pgbackrest /var/spool/pgbackrest \
 && useradd -m -s /bin/bash aeth && echo 'aeth ALL=(postgres) NOPASSWD: /usr/bin/pgbackrest' > /etc/sudoers.d/aeth \
 && sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication no/; s/^#\?Port .*/Port 2224/; s/^#\?ListenAddress 0.0.0.0/ListenAddress 127.0.0.1/' /etc/ssh/sshd_config \
 && ssh-keygen -A \
 && printf '[global]\nrepo1-path=/var/lib/pgbackrest\nrepo1-retention-full=2\nstart-fast=y\nlog-level-console=warn\n\n[main]\npg1-path=/var/lib/postgresql/16/main\npg1-port=5433\n' > /etc/pgbackrest.conf \
 && sed -i "s/^#\?port = .*/port = 5433/; s/^#\?listen_addresses = .*/listen_addresses = ''/" /etc/postgresql/16/main/postgresql.conf \
 && printf "archive_mode = on\narchive_command = 'pgbackrest --stanza=main archive-push %%p'\nwal_level = replica\n" >> /etc/postgresql/16/main/postgresql.conf
COPY start.sh /start.sh
CMD ["/bin/sh", "/start.sh"]
