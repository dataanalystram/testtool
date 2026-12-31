-- Workstream D (M2 connectors): durable incremental-sync state per tenant / connector /
-- connection / object. Holds the watermark (timestamp, keyset integer or vendor change token)
-- and the schema accepted on the last run (drift detection). Never holds secrets or record data.
-- Every checkpoint is also emitted as a `connector.sync.completed` outbox event.

CREATE TABLE axiom.connector_sync_state (
    tenant_id   uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    connector   text NOT NULL CHECK (connector ~ '^[a-z][a-z0-9_]{0,63}$'),
    connection  text NOT NULL CHECK (connection ~ '^[A-Za-z0-9._-]{1,128}$'),
    object      text NOT NULL CHECK (length(object) BETWEEN 1 AND 512),
    watermark   jsonb CHECK (watermark IS NULL OR pg_column_size(watermark) <= 4096),
    schema      jsonb CHECK (schema IS NULL OR pg_column_size(schema) <= 1048576),
    last_run_id text CHECK (last_run_id IS NULL OR length(last_run_id) BETWEEN 1 AND 128),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, connector, connection, object)
);

-- RLS enabled + FORCED, permissive tenant policy + restrictive tenant guard (SC-001).
SELECT axiom.apply_tenant_rls('axiom.connector_sync_state');
-- No DELETE: state is reset by writing a NULL watermark, which leaves a checkpoint trail.
GRANT SELECT, INSERT, UPDATE ON axiom.connector_sync_state TO axiom_runtime;
