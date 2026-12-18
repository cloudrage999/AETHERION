-- Toolchain builds (CAP-DEV-008, CAP-DEV-011, CAP-DEL-003) share the isolated build service and
-- table with documentation builds: compile and test with a language profile in the sandbox.
ALTER TABLE doc_builds DROP CONSTRAINT IF EXISTS doc_builds_tool_check;
ALTER TABLE doc_builds ADD CONSTRAINT doc_builds_tool_check
  CHECK (tool IN ('sphinx','doxygen','mkdocs','graphviz','c4','c-cpp','java','dotnet','go','python','node','rust'));
