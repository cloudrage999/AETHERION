-- Declarative UI extensions (CAP-EXT-009): console form submissions are a trigger of their own.
ALTER TABLE ext_invocations DROP CONSTRAINT IF EXISTS ext_invocations_trigger_check;
ALTER TABLE ext_invocations ADD CONSTRAINT ext_invocations_trigger_check CHECK (trigger IN ('manual','event','webhook','ui'));
