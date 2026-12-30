-- Tenant-owned data tables protected in M0: ontology types/entities/relationships, documents,
-- embeddings (pgvector), jobs and agent memory. Every table:
--   * tenant_id NOT NULL defaulting to the bound tenant
--   * PRIMARY KEY (tenant_id, id) and tenant-scoped UNIQUE constraints
--   * tenant-COMPOSITE foreign keys (FK smuggling across tenants is structurally impossible)
--   * RLS ENABLE + FORCE + permissive isolation + restrictive guard (axiom.apply_tenant_rls)

CREATE TABLE axiom.object_types (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id           uuid NOT NULL DEFAULT axiom.new_id(),
    api_name     text NOT NULL CHECK (api_name ~ '^[a-z][a-z0-9_]{0,62}$'),
    display_name text NOT NULL,
    version      integer NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, api_name, version)
);

CREATE TABLE axiom.relationship_types (
    tenant_id             uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id                    uuid NOT NULL DEFAULT axiom.new_id(),
    api_name              text NOT NULL CHECK (api_name ~ '^[a-z][a-z0-9_]{0,62}$'),
    source_object_type_id uuid NOT NULL,
    target_object_type_id uuid NOT NULL,
    cardinality           text NOT NULL CHECK (cardinality IN ('one_to_one', 'one_to_many', 'many_to_many')),
    created_at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, api_name),
    FOREIGN KEY (tenant_id, source_object_type_id) REFERENCES axiom.object_types (tenant_id, id),
    FOREIGN KEY (tenant_id, target_object_type_id) REFERENCES axiom.object_types (tenant_id, id)
);

CREATE TABLE axiom.entities (
    tenant_id       uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id              uuid NOT NULL DEFAULT axiom.new_id(),
    object_type_id  uuid NOT NULL,
    owner_id        text,
    classification  text NOT NULL DEFAULT 'internal' CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    properties      jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(properties) = 'object'),
    external_source text,
    external_id     text,
    version         integer NOT NULL DEFAULT 1,
    valid_from      timestamptz NOT NULL DEFAULT now(),
    valid_to        timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, external_source, external_id),
    FOREIGN KEY (tenant_id, object_type_id) REFERENCES axiom.object_types (tenant_id, id)
);
CREATE INDEX entities_type_idx ON axiom.entities (tenant_id, object_type_id);

CREATE TABLE axiom.relationships (
    tenant_id            uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id                   uuid NOT NULL DEFAULT axiom.new_id(),
    relationship_type_id uuid NOT NULL,
    source_entity_id     uuid NOT NULL,
    target_entity_id     uuid NOT NULL,
    properties           jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at           timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, relationship_type_id, source_entity_id, target_entity_id),
    FOREIGN KEY (tenant_id, relationship_type_id) REFERENCES axiom.relationship_types (tenant_id, id),
    FOREIGN KEY (tenant_id, source_entity_id) REFERENCES axiom.entities (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_entity_id) REFERENCES axiom.entities (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX relationships_source_idx ON axiom.relationships (tenant_id, source_entity_id);
CREATE INDEX relationships_target_idx ON axiom.relationships (tenant_id, target_entity_id);

CREATE TABLE axiom.documents (
    tenant_id      uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id             uuid NOT NULL DEFAULT axiom.new_id(),
    entity_id      uuid,
    storage_key    text NOT NULL,
    sha256         bytea NOT NULL CHECK (octet_length(sha256) = 32),
    content_type   text NOT NULL,
    byte_size      bigint NOT NULL CHECK (byte_size >= 0),
    classification text NOT NULL DEFAULT 'internal' CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, storage_key),
    FOREIGN KEY (tenant_id, entity_id) REFERENCES axiom.entities (tenant_id, id)
);

-- Embedding dimensionality is per model; the CHECK keeps rows self-consistent.
CREATE TABLE axiom.embeddings (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id          uuid NOT NULL DEFAULT axiom.new_id(),
    document_id uuid NOT NULL,
    model       text NOT NULL,
    dims        integer NOT NULL CHECK (dims BETWEEN 1 AND 16000),
    embedding   extensions.vector NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    CHECK (extensions.vector_dims(embedding) = dims),
    FOREIGN KEY (tenant_id, document_id) REFERENCES axiom.documents (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX embeddings_doc_idx ON axiom.embeddings (tenant_id, document_id);

CREATE TABLE axiom.jobs (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id           uuid NOT NULL DEFAULT axiom.new_id(),
    kind         text NOT NULL,
    payload      jsonb NOT NULL DEFAULT '{}'::jsonb,
    status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'dead', 'cancelled')),
    attempts     integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 50),
    run_at       timestamptz NOT NULL DEFAULT now(),
    locked_until timestamptz,
    last_error   text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX jobs_ready_idx ON axiom.jobs (tenant_id, run_at) WHERE status = 'queued';

CREATE TABLE axiom.agent_memory (
    tenant_id  uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id         uuid NOT NULL DEFAULT axiom.new_id(),
    agent_id   text NOT NULL,
    scope      text NOT NULL CHECK (scope IN ('session', 'agent', 'tenant')),
    content    text NOT NULL CHECK (length(content) <= 32768),
    trust      text NOT NULL CHECK (trust IN ('verified', 'user_provided', 'external_untrusted')),
    provenance jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX agent_memory_agent_idx ON axiom.agent_memory (tenant_id, agent_id);

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY[
    'axiom.object_types', 'axiom.relationship_types', 'axiom.entities', 'axiom.relationships',
    'axiom.documents', 'axiom.embeddings', 'axiom.jobs', 'axiom.agent_memory'
]::regclass[]) AS t;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    axiom.object_types, axiom.relationship_types, axiom.entities, axiom.relationships,
    axiom.documents, axiom.embeddings, axiom.jobs, axiom.agent_memory
TO axiom_runtime;
