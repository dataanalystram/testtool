-- Workstream D (M2 connectors): durable webhook replay protection. One row per accepted
-- delivery key (SHA-256 of connector, signature and timestamp; never the payload), kept until
-- expires_at, which is always past the delivery's timestamp-tolerance window. Holds no
-- secrets and no record data.

CREATE TABLE axiom.connector_webhook_deliveries (
    tenant_id    uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    connector    text NOT NULL CHECK (connector ~ '^[a-z][a-z0-9_]{0,63}$'),
    delivery_key text NOT NULL CHECK (delivery_key ~ '^whk:[0-9a-f]{64}$'),
    received_at  timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    CHECK (expires_at > received_at),
    PRIMARY KEY (tenant_id, connector, delivery_key)
);
CREATE INDEX connector_webhook_deliveries_expiry ON axiom.connector_webhook_deliveries (tenant_id, expires_at);

-- RLS enabled + FORCED, permissive tenant policy + restrictive tenant guard (SC-001).
SELECT axiom.apply_tenant_rls('axiom.connector_webhook_deliveries');
-- No DELETE: an expired key is taken over in place by the guard's conditional upsert.
GRANT SELECT, INSERT, UPDATE ON axiom.connector_webhook_deliveries TO axiom_runtime;
