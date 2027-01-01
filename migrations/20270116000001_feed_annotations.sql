-- M14 (frontend API add-on): Home feed tags and notes. An annotation is attached to a feed item
-- the caller can already see; it never widens access to the item. Defence in depth: each row
-- keeps the item's markings at write time, and the API returns a row only to a reader who holds
-- every one of them AND can currently see the item.

-- 1. Tags: one row per (item, tag, tagger). Everyone in the tenant who can see the item sees its
--    tags; only the tagger may remove their own tag. Rows are never updated.
CREATE TABLE axiom.feed_tags (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    item_id       text NOT NULL CHECK (item_id ~ '^(ins|out)_[0-9a-f]{32}$'),
    tag           text NOT NULL CHECK (tag ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    tagged_by     text NOT NULL CHECK (length(tagged_by) BETWEEN 1 AND 256),
    item_markings text[] NOT NULL DEFAULT '{}' CHECK (cardinality(item_markings) <= 32),
    tagged_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, item_id, tag, tagged_by)
);
CREATE TRIGGER feed_tags_owner BEFORE INSERT ON axiom.feed_tags
    FOR EACH ROW EXECUTE FUNCTION axiom.outcomes_author_guard('tagged_by');
CREATE TRIGGER feed_tags_immutable BEFORE UPDATE ON axiom.feed_tags
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER feed_tags_no_truncate BEFORE TRUNCATE ON axiom.feed_tags
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

-- 2. Notes: append-only. `private` notes are readable only by their author; `tenant` notes by
--    everyone in the tenant who can see the item. `mentions` are the @-links the author could see
--    when writing ({kind, id, label}); the API redacts a mention the reader cannot see.
CREATE TABLE axiom.feed_notes (
    tenant_id     uuid NOT NULL DEFAULT axiom.current_tenant() REFERENCES axiom.tenants (id),
    id            uuid NOT NULL DEFAULT axiom.new_id(),
    item_id       text NOT NULL CHECK (item_id ~ '^(ins|out)_[0-9a-f]{32}$'),
    body          text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 4000 AND btrim(body) <> ''),
    visibility    text NOT NULL CHECK (visibility IN ('private', 'tenant')),
    mentions      jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(mentions) = 'array' AND jsonb_array_length(mentions) <= 20),
    item_markings text[] NOT NULL DEFAULT '{}' CHECK (cardinality(item_markings) <= 32),
    author        text NOT NULL CHECK (length(author) BETWEEN 1 AND 256),
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX feed_notes_item ON axiom.feed_notes (tenant_id, item_id, created_at);
CREATE TRIGGER feed_notes_owner BEFORE INSERT ON axiom.feed_notes
    FOR EACH ROW EXECUTE FUNCTION axiom.outcomes_author_guard('author');
CREATE TRIGGER feed_notes_immutable BEFORE UPDATE OR DELETE ON axiom.feed_notes
    FOR EACH ROW EXECUTE FUNCTION axiom.reject_mutation();
CREATE TRIGGER feed_notes_no_truncate BEFORE TRUNCATE ON axiom.feed_notes
    FOR EACH STATEMENT EXECUTE FUNCTION axiom.reject_mutation();

SELECT axiom.apply_tenant_rls(t) FROM unnest(ARRAY['axiom.feed_tags', 'axiom.feed_notes']::regclass[]) AS t;

-- Only the tagger inserts or deletes their tag rows (on top of tenant isolation).
CREATE POLICY feed_tags_insert_own ON axiom.feed_tags AS RESTRICTIVE FOR INSERT TO axiom_runtime
    WITH CHECK (tagged_by = (SELECT principal_id FROM axiom.current_principal() LIMIT 1));
CREATE POLICY feed_tags_delete_own ON axiom.feed_tags AS RESTRICTIVE FOR DELETE TO axiom_runtime
    USING (tagged_by = (SELECT principal_id FROM axiom.current_principal() LIMIT 1));
-- A private note is visible to its author only.
CREATE POLICY feed_notes_private ON axiom.feed_notes AS RESTRICTIVE FOR SELECT TO axiom_runtime
    USING (visibility = 'tenant' OR author = (SELECT principal_id FROM axiom.current_principal() LIMIT 1));
CREATE POLICY feed_notes_insert_own ON axiom.feed_notes AS RESTRICTIVE FOR INSERT TO axiom_runtime
    WITH CHECK (author = (SELECT principal_id FROM axiom.current_principal() LIMIT 1));

GRANT SELECT, INSERT, DELETE ON axiom.feed_tags TO axiom_runtime;
GRANT SELECT, INSERT ON axiom.feed_notes TO axiom_runtime;
