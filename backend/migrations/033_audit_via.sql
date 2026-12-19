-- 033 — what made a call on somebody's behalf.
--
-- Reference DDL. The schema is applied by db.Migrate (AutoMigrate); this file
-- exists because on an on-prem install the database is often owned by a DBA who
-- will not read struct tags and may pre-apply a change under change control.
-- Every statement is idempotent. If this and the Go code disagree, the Go code
-- is what ran.

-- "mcp" or "console-assistant" when an assistant made the call as the person
-- the row names. NULL or empty on a call they made themselves, and on every row
-- written before the column existed.
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS via varchar(32);
