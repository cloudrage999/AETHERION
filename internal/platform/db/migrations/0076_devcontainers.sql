-- Dev Containers in workspaces (CAP-DEV-003): the validated devcontainer.json subset per
-- workspace, and the organization's allowlist of dev container image prefixes.
ALTER TABLE workspaces ADD COLUMN devcontainer jsonb;
ALTER TABLE workspace_settings ADD COLUMN devcontainer_images text[] NOT NULL DEFAULT '{}';
