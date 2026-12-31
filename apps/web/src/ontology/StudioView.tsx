import { Badge, Button, Card, DataTable } from "@axiom/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useMemo, useState } from "react";
import { ApiError } from "@/api/client";
import { useOntologyApi, type Impact, type ObjectTypeDef, type OntologyDefinition } from "@/api/ontology";
import { missingMarkings, typeLabel } from "./access";
import { AccessLens, ApiProblem, AssertionBadge, Loading, useAccess, useOntology } from "./common";

function dataTypeText(t: { kind: string; values?: string[]; object_type?: string }): string {
  if (t.kind === "enum" && t.values) return `enum (${t.values.join(", ")})`;
  if (t.kind === "object_ref" && t.object_type) return `ref → ${t.object_type}`;
  return t.kind;
}

/** Ontology Studio on the REAL API: published definition, versions, and (for ontology admins) draft → impact → publish. */
export function StudioView() {
  const api = useOntologyApi();
  const access = useAccess();
  const onto = useOntology();
  const versions = useQuery({ queryKey: ["ontology", "versions"], queryFn: ({ signal }) => api.versions(signal) });
  const [selected, setSelected] = useState<string | null>(null);
  const def = onto.data?.definition ?? null;
  const sel = def?.object_types.find((t) => t.api_name === selected) ?? def?.object_types[0] ?? null;

  return (
    <div className="ax-stack" data-testid="ontology-studio" data-real="true">
      <div className="ax-grid2">
        <Card
          title="Published ontology"
          actions={onto.data?.version ? <Badge tone="success">Version {onto.data.version}</Badge> : <Badge tone="warning">None published</Badge>}
        >
          {onto.isLoading && <Loading label="Loading the published ontology" />}
          {onto.error ? <ApiProblem error={onto.error} what="Published ontology" /> : null}
          {def && (
            <dl className="ax-dl" data-testid="studio-summary">
              <dt>Object types</dt>
              <dd>{def.object_types.length}</dd>
              <dt>Link types</dt>
              <dd>{def.link_types.length}</dd>
              <dt>Action types</dt>
              <dd>{def.action_types?.length ?? 0}</dd>
              <dt>Interfaces</dt>
              <dd>{def.interfaces?.length ?? 0}</dd>
            </dl>
          )}
          {onto.data && !def && <p className="ax-muted">No ontology has been published in this tenant yet.</p>}
        </Card>
        <AccessLens compact />
      </div>

      {access.canAuthor && <DemoSeedCard />}

      {def && (
        <>
          <DataTable
            caption="Object types (select one to see its properties)"
            rowKey={(t: ObjectTypeDef) => t.api_name}
            rows={def.object_types}
            columns={[
              {
                key: "name",
                header: "Type",
                render: (t) => (
                  <button type="button" className="ax-linkbtn" aria-pressed={sel?.api_name === t.api_name} onClick={() => setSelected(t.api_name)}>
                    {typeLabel(t)}
                  </button>
                ),
              },
              { key: "api", header: "API name", render: (t) => <code>{t.api_name}</code> },
              { key: "class", header: "Classification", render: (t) => t.classification },
              { key: "mk", header: "Markings", render: (t) => (t.markings.length ? t.markings.join(", ") : "—") },
              { key: "props", header: "Properties", render: (t) => t.properties.length },
              {
                key: "vis",
                header: "Instances visible to you",
                render: (t) => {
                  const miss = missingMarkings(t, access.markings);
                  return miss.length ? <Badge tone="warning">Hidden: needs {miss.join(", ")}</Badge> : <Badge tone="success">Yes</Badge>;
                },
              },
            ]}
          />
          {sel && (
            <DataTable
              caption={`Properties of ${typeLabel(sel)}`}
              rowKey={(p) => p.api_name}
              rows={sel.properties}
              columns={[
                { key: "name", header: "Property", render: (p) => <code>{p.api_name}</code> },
                { key: "type", header: "Data type", render: (p) => dataTypeText(p.data_type) },
                { key: "req", header: "Required", render: (p) => (p.required ? "yes" : "no") },
                { key: "class", header: "Classification", render: (p) => p.classification ?? "inherits type" },
              ]}
            />
          )}
          <DataTable
            caption="Link types"
            rowKey={(l) => l.api_name}
            rows={def.link_types}
            columns={[
              { key: "name", header: "Link type", render: (l) => <code>{l.api_name}</code> },
              { key: "ends", header: "Source → target", render: (l) => `${l.source} → ${l.target}` },
              { key: "card", header: "Cardinality", render: (l) => l.cardinality.replace(/_/g, " ") },
              {
                key: "as",
                header: "Allowed assertions",
                render: (l) => (
                  <span className="ax-inline">
                    {l.allowed_assertions.map((a) => (
                      <AssertionBadge key={a} a={a} />
                    ))}
                  </span>
                ),
              },
            ]}
          />
        </>
      )}

      <Card title="Versions">
        {versions.isLoading && <Loading label="Loading versions" />}
        {versions.error ? <ApiProblem error={versions.error} what="Versions" /> : null}
        {versions.data && (
          <DataTable
            caption="Ontology versions"
            rowKey={(v) => String(v.version)}
            rows={[...versions.data.versions].reverse()}
            columns={[
              { key: "v", header: "Version", render: (v) => v.version },
              {
                key: "s",
                header: "Status",
                render: (v) => <Badge tone={v.status === "published" ? "success" : v.status === "draft" ? "info" : "neutral"}>{v.status}</Badge>,
              },
              { key: "sha", header: "SHA-256", render: (v) => <code title={v.definition_sha256}>{v.definition_sha256.slice(0, 12)}</code> },
            ]}
          />
        )}
      </Card>

      {access.canAuthor ? (
        <DraftEditor published={def} />
      ) : (
        <p className="ax-muted" data-testid="studio-readonly">
          You have read access. Drafting and publishing ontology versions needs the ontology admin role; the API enforces this whatever the screen shows.
        </p>
      )}
    </div>
  );
}

function issuesFrom(e: unknown): string[] | null {
  if (!(e instanceof ApiError) || e.status !== 422) return null;
  try {
    const parsed: unknown = JSON.parse(e.problem?.detail ?? "");
    if (Array.isArray(parsed)) return parsed.map((i) => (typeof i === "object" && i ? Object.values(i as Record<string, unknown>).map(String).join(" — ") : String(i)));
  } catch {
    /* not a list of issues */
  }
  return e.problem?.detail ? [e.problem.detail] : null;
}

function DraftEditor({ published }: { published: OntologyDefinition | null }) {
  const api = useOntologyApi();
  const qc = useQueryClient();
  const id = useId();
  const [text, setText] = useState<string | null>(null);
  const [parseError, setParseError] = useState<string | null>(null);
  const [draft, setDraft] = useState<number | null>(null);
  const [impact, setImpact] = useState<Impact | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [published_, setPublished] = useState<number | null>(null);

  const save = useMutation({
    mutationFn: (d: OntologyDefinition) => api.createDraft(d),
    onSuccess: async (r) => {
      setDraft(r.version);
      setImpact((await api.impact(r.version)).impact);
      await qc.invalidateQueries({ queryKey: ["ontology", "versions"] });
    },
  });
  const publish = useMutation({
    mutationFn: (v: number) => api.publish(v),
    onSuccess: async (r) => {
      setPublished(r.version);
      setConfirm(false);
      setDraft(null);
      await qc.invalidateQueries({ queryKey: ["ontology"] });
    },
  });
  const issues = useMemo(() => issuesFrom(save.error), [save.error]);

  const start = () => {
    setText(JSON.stringify(published ?? { object_types: [], link_types: [] }, null, 2));
    setDraft(null);
    setImpact(null);
    setPublished(null);
    save.reset();
  };
  const onSave = () => {
    setParseError(null);
    try {
      save.mutate(JSON.parse(text ?? "") as OntologyDefinition);
    } catch {
      setParseError("The draft is not valid JSON.");
    }
  };

  return (
    <Card title="Draft and publish" actions={<Badge tone="info">Ontology admin</Badge>}>
      <div className="ax-stack" data-testid="draft-editor">
        <p className="ax-muted ax-small">
          A draft is validated by the server, then you review its impact against the published version before publishing. Publishing is audited.
        </p>
        <div className="ax-inline">
          <Button onClick={start} data-testid="draft-start">
            {text === null ? "Start a draft from the published version" : "Reset draft to the published version"}
          </Button>
        </div>
        {text !== null && (
          <>
            <label htmlFor={`${id}-json`} className="ax-label">
              Draft definition (JSON)
            </label>
            <textarea id={`${id}-json`} className="ax-input ax-code" rows={12} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} data-testid="draft-json" />
            <div className="ax-inline">
              <Button variant="primary" onClick={onSave} disabled={save.isPending} data-testid="draft-save">
                Save draft and check impact
              </Button>
            </div>
          </>
        )}
        {parseError && <p className="ax-error" role="alert">{parseError}</p>}
        {issues ? (
          <div className="ax-error" role="alert" data-testid="draft-issues">
            <strong>The server rejected the draft:</strong>
            <ul>
              {issues.map((i) => (
                <li key={i}>{i}</li>
              ))}
            </ul>
          </div>
        ) : save.error ? (
          <ApiProblem error={save.error} what="Saving the draft" />
        ) : null}
        {draft !== null && impact && (
          <div data-testid="draft-impact" className="ax-stack">
            <p>
              Draft <strong>version {draft}</strong> saved. Impact against the published version:
            </p>
            <dl className="ax-dl">
              <dt>Added</dt>
              <dd>{impact.added.length ? impact.added.join(", ") : "none"}</dd>
              <dt>Removed</dt>
              <dd>{impact.removed.length ? impact.removed.join(", ") : "none"}</dd>
              <dt>Changed</dt>
              <dd>{impact.changed.length ? impact.changed.join(", ") : "none"}</dd>
              <dt>Breaking</dt>
              <dd data-testid="impact-breaking">{impact.breaking.length ? impact.breaking.map((b) => `${b.element}: ${b.reason}`).join("; ") : "none"}</dd>
              <dt>Affected</dt>
              <dd>{impact.affected.length ? impact.affected.join(", ") : "none"}</dd>
            </dl>
            {!confirm ? (
              <div className="ax-inline">
                <Button onClick={() => setConfirm(true)} data-testid="publish-start">
                  Publish version {draft}…
                </Button>
              </div>
            ) : (
              <div className="ax-inline" role="group" aria-label="Confirm publish">
                <Button variant="primary" onClick={() => publish.mutate(draft)} disabled={publish.isPending} data-testid="publish-confirm">
                  Confirm: publish version {draft}
                </Button>
                <Button variant="ghost" onClick={() => setConfirm(false)}>
                  Cancel
                </Button>
              </div>
            )}
          </div>
        )}
        {publish.error ? <ApiProblem error={publish.error} what="Publishing" /> : null}
        {published_ !== null && (
          <p className="ax-ok" role="status" data-testid="publish-done">
            Version {published_} is now published.
          </p>
        )}
      </div>
    </Card>
  );
}

/** Local deployment profiles only: the API mounts the synthetic seed route there and nowhere else (404 otherwise). */
function DemoSeedCard() {
  const api = useOntologyApi();
  const qc = useQueryClient();
  const seed = useMutation({
    mutationFn: () => api.seedDemo(),
    onSuccess: () => qc.invalidateQueries(),
  });
  return (
    <Card title="Synthetic demo dataset" actions={<Badge tone="warning">Local profile only</Badge>}>
      <p className="ax-muted ax-small">
        Loads a synthetic multi-system dataset (CRM, customer success, billing, delivery, support, telemetry) into this tenant. The route exists only in
        local deployments and never replaces a published non-demo ontology.
      </p>
      <Button onClick={() => seed.mutate()} disabled={seed.isPending} data-testid="seed-demo">
        Load synthetic dataset
      </Button>
      {seed.error instanceof ApiError && seed.error.status === 404 ? (
        <p className="ax-muted" role="status">Not available in this deployment.</p>
      ) : seed.error ? (
        <ApiProblem error={seed.error} what="Loading the synthetic dataset" />
      ) : null}
      {seed.data && (
        <p className="ax-ok" role="status" data-testid="seed-done">
          {seed.data.report.already_seeded
            ? `Already loaded (ontology version ${seed.data.report.ontology_version}).`
            : `Loaded ${seed.data.report.objects} objects and ${seed.data.report.links} links (ontology version ${seed.data.report.ontology_version}); ${seed.data.audited_writes} audited writes.`}
        </p>
      )}
    </Card>
  );
}
