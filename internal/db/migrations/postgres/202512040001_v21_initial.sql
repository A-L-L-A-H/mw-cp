-- Atlas versioned migration: mw-cp v2.1 PostgreSQL baseline

-- Legacy PaaS and service tables (preserved)
CREATE TABLE IF NOT EXISTS services (
    id BIGSERIAL PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    image TEXT NOT NULL,
    command TEXT,
    env TEXT,
    ports TEXT,
    volumes TEXT,
    restart TEXT DEFAULT 'unless-stopped',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS deployments (
    id BIGSERIAL PRIMARY KEY,
    service_name TEXT NOT NULL,
    image TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    container_id TEXT,
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS service_status (
    name TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    last_check TEXT NOT NULL,
    container_id TEXT,
    error TEXT
);

CREATE TABLE IF NOT EXISTS paas_apps (
    slug TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    image TEXT NOT NULL,
    port INTEGER NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    env_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    compose_spec TEXT NOT NULL DEFAULT '',
    git_repo TEXT NOT NULL DEFAULT '',
    container_name TEXT NOT NULL,
    container_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'deploying',
    volumes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    memory_limit TEXT NOT NULL DEFAULT '',
    cpu_limit TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, slug)
);

CREATE TABLE IF NOT EXISTS paas_deployments (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT '',
    slug TEXT NOT NULL,
    app_id TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    image TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS paas_deployments_tenant_slug_idx ON paas_deployments(tenant_id, slug);

CREATE TABLE IF NOT EXISTS paas_ui_users (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'owner',
    tenant_id TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    rid_subject TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS setup_tokens (
    id TEXT PRIMARY KEY,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Ent-generated tenant and application tables
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT UNIQUE NOT NULL,
    plan_tier TEXT NOT NULL DEFAULT 'free',
    status TEXT NOT NULL DEFAULT 'pending',
    parent_tenant_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (parent_tenant_id) REFERENCES tenants(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS tenant_parent_tenant_id ON tenants(parent_tenant_id);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE NO ACTION,
    subject TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    name TEXT DEFAULT '',
    role TEXT NOT NULL DEFAULT 'reader',
    password_hash TEXT,
    salt TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS user_tenant_id ON users(tenant_id);
CREATE UNIQUE INDEX IF NOT EXISTS user_tenant_id_subject ON users(tenant_id, subject);
CREATE INDEX IF NOT EXISTS user_tenant_id_email ON users(tenant_id, email);

CREATE TABLE IF NOT EXISTS apps (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE NO ACTION,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    image TEXT DEFAULT '',
    port INTEGER NOT NULL DEFAULT 80,
    domain TEXT DEFAULT '',
    env_json JSONB,
    volumes_json JSONB,
    memory_limit TEXT DEFAULT '',
    cpu_limit TEXT DEFAULT '',
    compose_spec TEXT DEFAULT '',
    git_repo TEXT DEFAULT '',
    container_name TEXT DEFAULT '',
    container_id TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'deploying',
    autosleep_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    idle_timeout_seconds INTEGER NOT NULL DEFAULT 900,
    min_instances INTEGER NOT NULL DEFAULT 0,
    last_active_at TIMESTAMPTZ,
    wake_url TEXT DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(tenant_id, slug)
);
CREATE INDEX IF NOT EXISTS app_tenant_id ON apps(tenant_id);
CREATE UNIQUE INDEX IF NOT EXISTS app_tenant_id_slug ON apps(tenant_id, slug);

CREATE TABLE IF NOT EXISTS app_deployments (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE NO ACTION,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE NO ACTION,
    action TEXT NOT NULL,
    image TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    message TEXT DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS deployment_tenant_id ON app_deployments(tenant_id);
CREATE INDEX IF NOT EXISTS deployment_tenant_id_app_id ON app_deployments(tenant_id, app_id);
CREATE INDEX IF NOT EXISTS deployment_created_at ON app_deployments(created_at);

CREATE TABLE IF NOT EXISTS plans (
    id TEXT PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'free',
    description TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft',
    price_cents BIGINT NOT NULL DEFAULT 0,
    currency TEXT NOT NULL DEFAULT 'USD',
    billing_interval TEXT NOT NULL DEFAULT 'monthly',
    pricing_json JSONB,
    tax_inclusive BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS subscriptions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE NO ACTION,
    plan_id TEXT NOT NULL REFERENCES plans(id) ON DELETE NO ACTION,
    status TEXT NOT NULL DEFAULT 'trialing',
    provider TEXT DEFAULT '',
    provider_subscription_id TEXT,
    trial_ends_at TIMESTAMPTZ,
    current_period_start TIMESTAMPTZ,
    current_period_end TIMESTAMPTZ,
    cancel_at TIMESTAMPTZ,
    canceled_at TIMESTAMPTZ,
    billing_json JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS subscription_tenant_id ON subscriptions(tenant_id);
CREATE INDEX IF NOT EXISTS subscription_tenant_id_plan_id ON subscriptions(tenant_id, plan_id);
CREATE UNIQUE INDEX IF NOT EXISTS subscription_provider_subscription_id ON subscriptions(provider_subscription_id);

CREATE TABLE IF NOT EXISTS entitlements (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE NO ACTION,
    subscription_id TEXT REFERENCES subscriptions(id) ON DELETE SET NULL,
    plan_id TEXT REFERENCES plans(id) ON DELETE SET NULL,
    key TEXT NOT NULL,
    value_int BIGINT,
    value_bool BOOLEAN,
    value_json JSONB,
    state TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(tenant_id, key)
);
CREATE INDEX IF NOT EXISTS entitlement_tenant_id ON entitlements(tenant_id);
CREATE UNIQUE INDEX IF NOT EXISTS entitlement_tenant_id_key ON entitlements(tenant_id, key);

CREATE TABLE IF NOT EXISTS custom_domains (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE NO ACTION,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE NO ACTION,
    domain TEXT UNIQUE NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    verification_method TEXT NOT NULL DEFAULT 'dns',
    verification_token TEXT DEFAULT '',
    verification_history JSONB,
    verified_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS customdomain_tenant_id ON custom_domains(tenant_id);
CREATE INDEX IF NOT EXISTS customdomain_tenant_id_app_id ON custom_domains(tenant_id, app_id);

CREATE TABLE IF NOT EXISTS addon_installs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE NO ACTION,
    addon_id TEXT NOT NULL,
    slug TEXT NOT NULL,
    name TEXT DEFAULT '',
    version TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'validating',
    manifest_hash TEXT DEFAULT '',
    signature TEXT DEFAULT '',
    revenue_share_bps INTEGER NOT NULL DEFAULT 0,
    config_json JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(tenant_id, addon_id, version)
);
CREATE INDEX IF NOT EXISTS addoninstall_tenant_id ON addon_installs(tenant_id);
CREATE UNIQUE INDEX IF NOT EXISTS addoninstall_tenant_id_addon_id_version ON addon_installs(tenant_id, addon_id, version);

CREATE TABLE IF NOT EXISTS invoices (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE NO ACTION,
    subscription_id TEXT REFERENCES subscriptions(id) ON DELETE SET NULL,
    number TEXT UNIQUE NOT NULL,
    currency TEXT NOT NULL DEFAULT 'USD',
    amount_cents BIGINT NOT NULL DEFAULT 0,
    tax_cents BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'draft',
    provider TEXT DEFAULT '',
    provider_invoice_id TEXT,
    period_start TIMESTAMPTZ,
    period_end TIMESTAMPTZ,
    due_at TIMESTAMPTZ,
    paid_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS invoice_tenant_id ON invoices(tenant_id);
CREATE INDEX IF NOT EXISTS invoice_tenant_id_status ON invoices(tenant_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS invoice_provider_invoice_id ON invoices(provider_invoice_id);

CREATE TABLE IF NOT EXISTS usage_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE NO ACTION,
    app_id TEXT REFERENCES apps(id) ON DELETE SET NULL,
    dimension TEXT NOT NULL,
    quantity BIGINT NOT NULL DEFAULT 0,
    unit TEXT DEFAULT '',
    correlation_id TEXT NOT NULL,
    payload JSONB,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS usageevent_tenant_id ON usage_events(tenant_id);
CREATE INDEX IF NOT EXISTS usageevent_tenant_id_correlation_id ON usage_events(tenant_id, correlation_id);
CREATE INDEX IF NOT EXISTS usageevent_tenant_id_dimension_occurred_at ON usage_events(tenant_id, dimension, occurred_at);

CREATE TABLE IF NOT EXISTS evidence_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE NO ACTION,
    app_id TEXT REFERENCES apps(id) ON DELETE SET NULL,
    actor_subject TEXT DEFAULT '',
    action TEXT NOT NULL,
    resource_type TEXT DEFAULT '',
    resource_id TEXT DEFAULT '',
    correlation_id TEXT NOT NULL,
    build_manifest_hash TEXT DEFAULT '',
    config_diff JSONB,
    payload JSONB,
    signature TEXT DEFAULT '',
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS evidenceevent_tenant_id ON evidence_events(tenant_id);
CREATE INDEX IF NOT EXISTS evidenceevent_tenant_id_correlation_id ON evidence_events(tenant_id, correlation_id);
CREATE INDEX IF NOT EXISTS evidenceevent_tenant_id_action_occurred_at ON evidence_events(tenant_id, action, occurred_at);
