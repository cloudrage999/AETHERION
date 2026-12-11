#!/bin/sh
set -e
mkdir -p /home/aeth/.ssh && echo "$PUBLIC_KEY" > /home/aeth/.ssh/authorized_keys
chown -R aeth /home/aeth/.ssh && chmod 600 /home/aeth/.ssh/authorized_keys
pg_ctlcluster 16 main start
su postgres -c "psql -p 5433 -qc 'CREATE TABLE IF NOT EXISTS t(id int); INSERT INTO t SELECT generate_series(1,10000)'"
su postgres -c "pgbackrest --stanza=main stanza-create"
exec /usr/sbin/sshd -D -e
