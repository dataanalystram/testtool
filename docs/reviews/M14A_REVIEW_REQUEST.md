# M14A review request: Home feed tags and notes (PR #32)

Branch `build/m14-feed-tags-api`, base `main`. Draft; not to be merged until a reviewer signs off.
CI status for the current head is recorded in the PR body and in the final section below.

## What this adds

- **API** (`crates/api/src/feed_annotations.rs`, routed from `crates/api/src/lib.rs`):
  - `GET /v1/feed/annotations` — tags and notes for items in the caller's own feed.
  - `PUT /v1/feed/{id}/tags/{tag}` / `DELETE /v1/feed/{id}/tags/{tag}` — add own tag (insert `ON CONFLICT DO NOTHING`) / remove own tag (204).
  - `POST /v1/feed/{id}/notes` — private or tenant-visible note with @-mentions.
  - Contract types from `axiom_contracts::feed` (contracts 0.3.0, PR #29): `FeedTag`, `FeedNote`, `FeedItemRef`, `NoteVisibility`, `TenantId`/`PrincipalId` newtypes.
- **Migration** `migrations/20270116000001_feed_annotations.sql` (M14 block 20270116000000–20270116009999, registered in `docs/integration/MIGRATION_REGISTER.md`; integration-guards and the assurance control check know the block).
- **Web**: `AxiomApi` gains `listFeedAnnotations/addFeedTag/removeFeedTag/addFeedNote`; Home (`HomePage.tsx`, `FeedDetail.tsx`) uses the real API; only own tags removable; note audience choice, author (short id, full id as screen-reader text) and relative time; `TagList` supports per-tag removability. Mock session stays local and says so.
- **Tests**: unit tests in the module (tag pattern, body rules, markings cover, mention redaction, item refs); PG + Keycloak HTTP test IO-007 in `crates/api/tests/outcomes_api_e2e.rs`; Vitest (`App.test.tsx`, fake annotation store); Playwright `workspace.spec.ts` on the real API (author vs second person, private note never leaks, only the tagger removes, persists across navigation; restricted user never receives another person's private note).

## Security model (please check each)

1. Tenant header naming another tenant → 403 + deny audit (outcomes conventions).
2. Central authorisation with bound single-use permit; deny audit on refusal; allow audit appended in the same transaction.
3. Work runs in the caller's tenant-bound transaction with the principal bound (`begin_as`); tenant RLS via `axiom.apply_tenant_rls`.
4. Restrictive RLS: only the tagger inserts/deletes their tag rows; notes insert only as author; private notes readable only by author.
5. Tags immutable (no UPDATE), notes immutable (no UPDATE/DELETE), TRUNCATE rejected on both; `axiom_runtime` gets SELECT/INSERT/DELETE on tags, SELECT/INSERT on notes.
6. Marking-aware reads: annotation returned only for an item in the caller's feed right now, and only if the reader holds every marking stored on the row at write time.
7. An item the caller cannot see answers 404, same as a missing item (no existence oracle).
8. @-mentions the reader cannot see are redacted (label replaced, target withheld) for readers other than the author.
9. Input bounds in DB CHECKs and handler validation: item id `^(ins|out)_[0-9a-f]{32}$`, tag `^[a-z0-9][a-z0-9_-]{0,63}$`, body 1–4000 chars non-blank, ≤20 mentions, ≤32 markings.

## Questions for the reviewer

- **Authorisation borrowing**: reading, tagging and private notes need `list entity`; tenant-visible notes also need `create entity`. This borrows existing grants until the security owner adds an annotation resource type. Acceptable for M14, or block on a dedicated resource type?
- **Markings snapshot**: rows keep the item's markings at write time. If an item later gains a marking, the older annotation stays readable to holders of the *old* set only while the item is still in their feed (layer 1). Is this the intended semantics?
- **Note immutability**: no edit/delete for notes (audit-first). Product may ask for delete-own; that would need a tombstone design.
- **Tag removal**: tags are shared-visible but removable only by the tagger. Confirm no admin override is wanted in M14.

## Out of scope

- Annotation resource type in the authorisation model (security owner).
- Notifications for @-mentions.
