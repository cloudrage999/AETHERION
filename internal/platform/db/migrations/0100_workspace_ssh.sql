-- SSH workspaces for desktop IDEs (CAP-DEV-009): the owner's public keys.
ALTER TABLE workspaces ADD COLUMN ssh_keys text[];
ALTER TABLE workspaces ADD CONSTRAINT workspaces_ssh_keys_check CHECK ((ide = 'ssh') = (ssh_keys IS NOT NULL AND cardinality(ssh_keys) BETWEEN 1 AND 10));
