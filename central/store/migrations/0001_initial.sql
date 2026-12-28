-- Every table holding tenant data carries organization_id and, where it belongs
-- to a project, project_id. Composite foreign keys make it impossible to attach
-- a row of one tenant to a parent of another.

CREATE TABLE organizations (
    id         text PRIMARY KEY,
    name       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id              text PRIMARY KEY,
    organization_id text NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    email           text NOT NULL,
    password_hash   text NOT NULL,
    role            text NOT NULL CHECK (role IN ('owner', 'admin', 'analyst', 'viewer')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    disabled_at     timestamptz
);
CREATE UNIQUE INDEX users_email ON users (lower(email));

CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY,
    user_id    text NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_expiry ON sessions (expires_at);

CREATE TABLE projects (
    id              text PRIMARY KEY,
    organization_id text NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    name            text NOT NULL,
    retention_days  int  NOT NULL DEFAULT 90 CHECK (retention_days BETWEEN 1 AND 3650),
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name),
    UNIQUE (id, organization_id)
);

CREATE TABLE agents (
    id              text PRIMARY KEY,
    project_id      text NOT NULL,
    organization_id text NOT NULL,
    name            text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_seen_at    timestamptz,
    version         text NOT NULL DEFAULT '',
    health          jsonb,
    revoked_at      timestamptz,
    FOREIGN KEY (project_id, organization_id) REFERENCES projects (id, organization_id) ON DELETE CASCADE,
    UNIQUE (id, project_id)
);
CREATE INDEX agents_project ON agents (project_id);

CREATE TABLE agent_tokens (
    token_hash      bytea PRIMARY KEY,
    kind            text NOT NULL CHECK (kind IN ('agent', 'enrolment')),
    project_id      text NOT NULL,
    organization_id text NOT NULL,
    agent_id        text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz,
    revoked_at      timestamptz,
    FOREIGN KEY (project_id, organization_id) REFERENCES projects (id, organization_id) ON DELETE CASCADE,
    FOREIGN KEY (agent_id, project_id) REFERENCES agents (id, project_id) ON DELETE CASCADE,
    CHECK ((kind = 'agent') = (agent_id IS NOT NULL))
);
CREATE INDEX agent_tokens_agent ON agent_tokens (agent_id);

CREATE TABLE security_events (
    project_id      text NOT NULL,
    organization_id text NOT NULL,
    event_id        text NOT NULL,
    agent_id        text NOT NULL,
    event_type      text NOT NULL,
    severity        smallint NOT NULL,
    resource_id     text NOT NULL DEFAULT '',
    resource_kind   text NOT NULL DEFAULT '',
    actor_ref       text NOT NULL DEFAULT '',
    integration     text NOT NULL,
    occurred_at     timestamptz NOT NULL,
    observed_at     timestamptz NOT NULL,
    ingested_at     timestamptz NOT NULL DEFAULT now(),
    event           jsonb NOT NULL,
    group_key       text NOT NULL DEFAULT '',
    processed_at    timestamptz,
    PRIMARY KEY (project_id, event_id),
    FOREIGN KEY (agent_id, project_id) REFERENCES agents (id, project_id) ON DELETE CASCADE
);
CREATE INDEX security_events_newest ON security_events (project_id, ingested_at DESC, event_id DESC);
CREATE INDEX security_events_group ON security_events (project_id, group_key, observed_at);
CREATE INDEX security_events_waiting ON security_events (project_id, observed_at) WHERE processed_at IS NULL;
-- Credential use is rare, and is looked up for every actor evaluated.
CREATE INDEX security_events_credential_use ON security_events (project_id, actor_ref, observed_at)
    WHERE event_type IN ('credential.usage_attempted', 'credential.usage_confirmed');

CREATE TABLE decoy_resources (
    project_id      text NOT NULL,
    organization_id text NOT NULL,
    agent_id        text NOT NULL,
    resource_id     text NOT NULL,
    set_id          text NOT NULL DEFAULT '',
    kind            text NOT NULL,
    name            text NOT NULL,
    status          text NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, agent_id, resource_id),
    FOREIGN KEY (agent_id, project_id) REFERENCES agents (id, project_id) ON DELETE CASCADE
);

-- Identifiers and state only: the server never receives values or fingerprints.
CREATE TABLE canary_credentials (
    project_id      text NOT NULL,
    organization_id text NOT NULL,
    agent_id        text NOT NULL,
    canary_id       text NOT NULL,
    set_id          text NOT NULL DEFAULT '',
    resource_id     text NOT NULL DEFAULT '',
    type            text NOT NULL,
    status          text NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, agent_id, canary_id),
    FOREIGN KEY (agent_id, project_id) REFERENCES agents (id, project_id) ON DELETE CASCADE
);

CREATE TABLE incidents (
    id              text PRIMARY KEY,
    project_id      text NOT NULL,
    organization_id text NOT NULL,
    group_key       text NOT NULL,
    title           text NOT NULL,
    status          text NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open', 'acknowledged', 'investigating', 'resolved', 'false_positive')),
    priority        text NOT NULL CHECK (priority IN ('low', 'medium', 'high', 'critical')),
    score           int  NOT NULL,
    assessment      jsonb NOT NULL,
    first_event_at  timestamptz NOT NULL,
    last_event_at   timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    resolved_at     timestamptz,
    FOREIGN KEY (project_id, organization_id) REFERENCES projects (id, organization_id) ON DELETE CASCADE,
    UNIQUE (id, project_id)
);
CREATE INDEX incidents_newest ON incidents (project_id, last_event_at DESC, id DESC);
CREATE INDEX incidents_group ON incidents (project_id, group_key);

CREATE TABLE incident_events (
    incident_id text NOT NULL,
    project_id  text NOT NULL,
    event_id    text NOT NULL,
    PRIMARY KEY (incident_id, event_id),
    FOREIGN KEY (incident_id, project_id) REFERENCES incidents (id, project_id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, event_id) REFERENCES security_events (project_id, event_id) ON DELETE CASCADE
);
CREATE INDEX incident_events_event ON incident_events (project_id, event_id);

CREATE TABLE project_policies (
    project_id      text PRIMARY KEY,
    organization_id text NOT NULL,
    policy          jsonb NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, organization_id) REFERENCES projects (id, organization_id) ON DELETE CASCADE
);

CREATE TABLE alert_rules (
    id              text PRIMARY KEY,
    project_id      text NOT NULL,
    organization_id text NOT NULL,
    name            text NOT NULL,
    channel         text NOT NULL CHECK (channel IN ('dashboard', 'email', 'slack', 'discord', 'webhook')),
    -- Addresses and signing keys are secrets; they are stored encrypted.
    target          bytea,
    secret          bytea,
    min_priority    text NOT NULL CHECK (min_priority IN ('low', 'medium', 'high', 'critical')),
    enabled         boolean NOT NULL DEFAULT true,
    created_at      timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, organization_id) REFERENCES projects (id, organization_id) ON DELETE CASCADE,
    UNIQUE (id, project_id)
);
CREATE INDEX alert_rules_project ON alert_rules (project_id);

CREATE TABLE notifications (
    id              text PRIMARY KEY,
    project_id      text NOT NULL,
    organization_id text NOT NULL,
    incident_id     text NOT NULL,
    rule_id         text NOT NULL,
    channel         text NOT NULL,
    priority        text NOT NULL,
    status          text NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
    attempts        int NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz,
    acknowledged_at timestamptz,
    acknowledged_by text,
    UNIQUE (incident_id, rule_id, priority),
    FOREIGN KEY (incident_id, project_id) REFERENCES incidents (id, project_id) ON DELETE CASCADE,
    FOREIGN KEY (rule_id, project_id) REFERENCES alert_rules (id, project_id) ON DELETE CASCADE
);
CREATE INDEX notifications_newest ON notifications (project_id, created_at DESC, id DESC);
CREATE INDEX notifications_due ON notifications (next_attempt_at) WHERE status = 'pending';

CREATE TABLE audit_logs (
    id              bigserial PRIMARY KEY,
    organization_id text NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    project_id      text,
    actor           text NOT NULL,
    action          text NOT NULL,
    target          text NOT NULL DEFAULT '',
    ip              text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_logs_newest ON audit_logs (organization_id, id DESC);
