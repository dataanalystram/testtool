-- Reliable events: transactional outbox, idempotency keys and consumer de-duplication.
-- Delivery is AT-LEAST-ONCE. Exactly-once *effects* are achieved only for consumers that
-- record processed event ids in the same transaction as their side effects.

CREATE TABLE axiom.outbox_events (
    tenant_id        uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id               uuid NOT NULL DEFAULT axiom.new_id(),
    seq              bigint GENERATED ALWAYS AS IDENTITY,
    aggregate_type   text NOT NULL,
    aggregate_id     uuid NOT NULL,
    event_type       text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_.]{2,127}$'),
    payload          jsonb NOT NULL CHECK (pg_column_size(payload) <= 65536),
    idempotency_key  text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    correlation_id   text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    available_at     timestamptz NOT NULL DEFAULT now(),
    published_at     timestamptz,
    attempts         integer NOT NULL DEFAULT 0,
    last_error       text,
    dead_lettered_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX outbox_pending_idx ON axiom.outbox_events (available_at, seq)
    WHERE published_at IS NULL AND dead_lettered_at IS NULL;

SELECT axiom.apply_tenant_rls('axiom.outbox_events');
GRANT SELECT, INSERT ON axiom.outbox_events TO axiom_runtime;

-- The relay is the single cross-tenant reader. It is confined by GRANTS (outbox only, a fixed
-- set of updatable delivery columns) rather than by tenant context.
CREATE POLICY relay_delivery ON axiom.outbox_events AS PERMISSIVE FOR ALL TO axiom_relay USING (true) WITH CHECK (true);
GRANT SELECT ON axiom.outbox_events TO axiom_relay;
GRANT UPDATE (available_at, published_at, attempts, last_error, dead_lettered_at) ON axiom.outbox_events TO axiom_relay;

CREATE TABLE axiom.idempotency_keys (
    tenant_id       uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    scope           text NOT NULL,
    key             text NOT NULL CHECK (length(key) BETWEEN 8 AND 200),
    request_hash    bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    status          text NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress', 'completed')),
    response_status integer,
    response_body   jsonb,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL DEFAULT now() + interval '24 hours',
    PRIMARY KEY (tenant_id, scope, key)
);
SELECT axiom.apply_tenant_rls('axiom.idempotency_keys');
GRANT SELECT, INSERT, UPDATE ON axiom.idempotency_keys TO axiom_runtime;

CREATE TABLE axiom.processed_events (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    consumer     text NOT NULL,
    event_id     uuid NOT NULL,
    processed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, consumer, event_id)
);
SELECT axiom.apply_tenant_rls('axiom.processed_events');
GRANT SELECT, INSERT ON axiom.processed_events TO axiom_runtime;
