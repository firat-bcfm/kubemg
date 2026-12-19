-- 035 — how many questions each person has asked the console's assistant today.
--
-- Reference DDL. The schema is applied by db.Migrate (AutoMigrate); this file
-- exists because on an on-prem install the database is often owned by a DBA who
-- will not read struct tags and may pre-apply a change under change control.
-- Every statement is idempotent. If this and the Go code disagree, the Go code
-- is what ran.

-- One row per person. A new day (UTC) starts the count again in place.
CREATE TABLE IF NOT EXISTS ai_usage (
    user_id   bigint PRIMARY KEY,
    day       varchar(10) NOT NULL,
    questions bigint NOT NULL
);
