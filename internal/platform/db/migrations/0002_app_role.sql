-- Row-level security is bypassed by superusers and BYPASSRLS roles. When aetherd connects with
-- such a role (common in development), tenant transactions switch to this unprivileged role with
-- SET LOCAL ROLE so RLS policies are always enforced (see db.InTenant).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    BEGIN
      CREATE ROLE aether_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
    EXCEPTION WHEN insufficient_privilege THEN
      RAISE NOTICE 'cannot create role aether_app; connect aetherd with a non-superuser role so RLS applies';
    END;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    EXECUTE format('GRANT aether_app TO %I', current_user);
    GRANT USAGE ON SCHEMA public TO aether_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO aether_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO aether_app;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO aether_app;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO aether_app;
  END IF;
END $$;
