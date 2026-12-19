-- 032 — the read-only group, and whether a cluster's agent may assert it.
--
-- Reference DDL. The schema is applied by db.Migrate (AutoMigrate); this file
-- exists because on an on-prem install the database is often owned by a DBA who
-- will not read struct tags and may pre-apply a change under change control.
-- Every statement is idempotent. If this and the Go code disagree, the Go code
-- is what ran.

-- Set when an administrator confirms that the agent package applied on the
-- cluster names kubemg:readonly, and cleared if the cluster shows it does not.
ALTER TABLE clusters ADD COLUMN IF NOT EXISTS agent_read_only_group boolean NOT NULL DEFAULT false;
