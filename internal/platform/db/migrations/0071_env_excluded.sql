-- Selective install (CAP-ENV-007): optional blueprint resources left out of an environment.
ALTER TABLE environments ADD COLUMN excluded text[] NOT NULL DEFAULT '{}';
