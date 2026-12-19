-- 031 — read-only mode, and the kubeconfigs issued read-only.
--
-- Reference DDL. The schema is applied by db.Migrate (AutoMigrate); this file
-- exists because on an on-prem install the database is often owned by a DBA who
-- will not read struct tags and may pre-apply a change under change control.
-- Every statement is idempotent. If this and the Go code disagree, the Go code
-- is what ran.

-- When the mode ends and which clusters it covers ('production' or 'all'). Both
-- empty is off; a scope with no end runs until it is turned off.
ALTER TABLE users ADD COLUMN IF NOT EXISTS read_only_until timestamptz;
ALTER TABLE users ADD COLUMN IF NOT EXISTS read_only_scope varchar(20) NOT NULL DEFAULT '';

-- A kubeconfig whose own token only reads.
ALTER TABLE kubeconfig_issuances ADD COLUMN IF NOT EXISTS read_only boolean NOT NULL DEFAULT false;
