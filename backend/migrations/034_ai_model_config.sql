-- 034 — the language model the console's assistant asks.
--
-- Reference DDL. The schema is applied by db.Migrate (AutoMigrate); this file
-- exists because on an on-prem install the database is often owned by a DBA who
-- will not read struct tags and may pre-apply a change under change control.
-- Every statement is idempotent. If this and the Go code disagree, the Go code
-- is what ran.

-- One row (id 1), absent until an administrator connects a model. api_key is
-- sealed under KUBEMG_SECRET_KEY, like every other stored credential.
CREATE TABLE IF NOT EXISTS ai_model_configs (
    id                bigserial PRIMARY KEY,
    protocol          varchar(16)  NOT NULL,
    base_url          varchar(512) NOT NULL,
    model             varchar(255) NOT NULL,
    api_key           text,
    ca_bundle         text,
    allow_http        boolean NOT NULL DEFAULT false,
    questions_per_day bigint  NOT NULL,
    max_rounds        bigint  NOT NULL,
    max_output_tokens bigint  NOT NULL,
    updated_at        timestamptz,
    updated_by        bigint
);
