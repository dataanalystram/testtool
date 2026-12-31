import { Badge, Button, Card, DataTable } from "@axiom/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { ASSET_TYPES, useCatalogApi, type AssetDetail, type AssetSummary } from "@/api/catalog";
import { ApiProblem, Loading } from "@/ontology/common";
import { CertBadge, ClassBadge, typeText } from "./common";

/**
 * Data Catalog on the REAL API (GET /v1/catalog/assets, GET /v1/catalog/assets/{id}). Search matches
 * only assets the caller may see; the count is a count of visible results. Redacted fields are named,
 * never valued. Request access posts a real access request (own requests only).
 */
export function CatalogView() {
  const api = useCatalogApi();
  const [params, setParams] = useSearchParams();
  const sel = params.get("id");
  const [q, setQ] = useState(params.get("q") ?? "");
  const [dq, setDq] = useState(q);
  const [type, setType] = useState("");
  const [certified, setCertified] = useState(false);
  const searchId = useId();
  const typeId = useId();
  useEffect(() => {
    const t = window.setTimeout(() => setDq(q.trim()), 250);
    return () => window.clearTimeout(t);
  }, [q]);
  const r = useQuery({
    queryKey: ["catalog", "search", dq, type, certified],
    queryFn: ({ signal }) => api.search({ q: dq || undefined, type: type || undefined, certified, limit: 50 }, signal),
  });
  const settled = q.trim() === dq && !r.isFetching;
  const items = r.data?.items ?? [];
  const pick = (id: string) =>
    setParams((prev) => {
      const n = new URLSearchParams(prev);
      n.set("id", id);
      return n;
    });

  return (
    <div className="ax-stack" data-testid="catalog-view" data-real="true">
      <div className="ax-graph-toolbar">
        <div className="ax-picker">
          <label htmlFor={searchId} className="ax-label">
            Search assets
          </label>
          <input id={searchId} className="ax-input" type="search" value={q} onChange={(e) => setQ(e.target.value)} autoComplete="off" placeholder="Name, qualified name or description" data-testid="catalog-search" />
        </div>
        <div className="ax-inline ax-graph-controls">
          <label htmlFor={typeId} className="ax-label">
            Type
          </label>
          <select id={typeId} className="ax-input" value={type} onChange={(e) => setType(e.target.value)} data-testid="catalog-type">
            <option value="">Any type</option>
            {ASSET_TYPES.map((t) => (
              <option key={t} value={t}>
                {typeText(t)}
              </option>
            ))}
          </select>
          <label className="ax-inline">
            <input type="checkbox" checked={certified} onChange={(e) => setCertified(e.target.checked)} /> Certified only
          </label>
        </div>
      </div>
      {r.error ? <ApiProblem error={r.error} what="Catalog search" /> : null}
      <p className="ax-small ax-muted" data-testid="catalog-count" data-settled={settled ? "true" : "false"} data-count={items.length} aria-live="polite">
        {r.isLoading ? "Searching…" : `${items.length}${r.data?.has_more ? "+" : ""} assets visible to you`}. Assets you may not see are left out of results and counts.
      </p>
      <div className="ax-graph-layout">
        <DataTable
          caption="Catalog assets visible to you"
          rowKey={(a: AssetSummary) => a.id}
          rows={items}
          columns={[
            {
              key: "n",
              header: "Asset",
              render: (a) => (
                <button type="button" className="ax-linkbtn" onClick={() => pick(a.id)} aria-pressed={sel === a.id} data-testid="asset-row" data-qn={a.qualified_name}>
                  {a.name}
                </button>
              ),
            },
            { key: "t", header: "Type", render: (a) => typeText(a.asset_type) },
            { key: "q", header: "Qualified name", render: (a) => <code>{a.qualified_name}</code> },
            { key: "c", header: "Classification", render: (a) => <ClassBadge c={a.effective_classification} /> },
            { key: "z", header: "Trust", render: (a) => <CertBadge c={a.certification} /> },
          ]}
        />
        <aside className="ax-graph-side" aria-label="Asset details">
          {sel ? <AssetDetailCard id={sel} /> : <p className="ax-muted">Select an asset to see its details, lineage and glossary terms.</p>}
        </aside>
      </div>
    </div>
  );
}

function Row({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div className="ax-dl__row">
      <dt>{k}</dt>
      <dd>{children}</dd>
    </div>
  );
}

export function AssetDetailCard({ id }: { id: string }) {
  const api = useCatalogApi();
  const qc = useQueryClient();
  const a = useQuery({ queryKey: ["catalog", "asset", id], queryFn: ({ signal }) => api.asset(id, signal), retry: false });
  const [reason, setReason] = useState("");
  const reasonId = useId();
  const req = useMutation({
    mutationFn: () => api.requestAccess(id, reason.trim()),
    onSuccess: () => {
      setReason("");
      void qc.invalidateQueries({ queryKey: ["catalog", "requests"] });
    },
  });
  if (a.isLoading) return <Loading label="Loading asset" />;
  if (a.error) return <ApiProblem error={a.error} what="Asset" />;
  const d = a.data as AssetDetail;
  return (
    <Card title={d.name} actions={<CertBadge c={d.certification} />}>
      <div data-testid="asset-detail" data-asset={d.qualified_name}>
        <dl className="ax-dl">
          <Row k="Qualified name">
            <code>{d.qualified_name}</code>
          </Row>
          <Row k="Type">{typeText(d.asset_type)}</Row>
          <Row k="Classification">
            <ClassBadge c={d.effective_classification} />
            {d.effective_classification !== d.classification ? <span className="ax-muted"> (declared {d.classification}, raised by labels or lineage)</span> : null}
          </Row>
          <Row k="Markings">{d.markings.length ? d.markings.join(", ") : "none"}</Row>
          <Row k="Domain">{d.domain ?? "—"}</Row>
          {d.description !== undefined && <Row k="Description">{d.description ?? "—"}</Row>}
          {d.owners && <Row k="Owners">{d.owners.length ? d.owners.map((o) => `${o.principal_id} (${o.role.replace(/_/g, " ")})`).join(", ") : "none"}</Row>}
          {d.tags && <Row k="Tags">{d.tags.length ? d.tags.map((t) => `${t.key}=${t.value}`).join(", ") : "none"}</Row>}
          {d.labels && <Row k="Sensitivity labels">{d.labels.length ? d.labels.map((l) => `${l.label} (${l.level}${l.source === "propagated" ? ", propagated" : ""})`).join(", ") : "none"}</Row>}
          {d.terms && (
            <Row k="Glossary terms">
              {d.terms.length === 0 ? (
                "none"
              ) : (
                <span className="ax-inline" data-testid="asset-terms">
                  {d.terms.map((t) => (
                    <Link key={t.id} to={`/data/glossary?id=${t.glossary_id}&term=${t.id}`} data-testid="asset-term">
                      {t.name}
                    </Link>
                  ))}
                </span>
              )}
            </Row>
          )}
          {d.parent && <Row k="Parent">{d.parent.name}</Row>}
          {d.children.length > 0 && <Row k="Children">{d.children.map((c) => c.name).join(", ")}</Row>}
          {d.redacted_fields.map((f) => (
            <Row key={f} k={f}>
              <Badge tone="warning">Redacted for you</Badge>
            </Row>
          ))}
          <Row k="Version">{d.version}</Row>
        </dl>
        <div className="ax-inline ax-actions">
          <Link className="ax-btn ax-btn--secondary ax-btn--sm" to={`/data/lineage?asset=${d.id}`} data-testid="open-lineage">
            Open lineage
          </Link>
          <Link className="ax-btn ax-btn--ghost ax-btn--sm" to="/data/access-requests">
            My access requests
          </Link>
        </div>
        <form
          className="ax-stack"
          onSubmit={(e) => {
            e.preventDefault();
            if (reason.trim()) req.mutate();
          }}
        >
          <label htmlFor={reasonId} className="ax-label">
            Request access to this data (reason)
          </label>
          <textarea id={reasonId} className="ax-input" rows={2} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} data-testid="request-reason" />
          <div>
            <Button type="submit" size="sm" disabled={!reason.trim() || req.isPending} data-testid="request-access">
              Request access
            </Button>
          </div>
          {req.error ? <ApiProblem error={req.error} what="Access request" /> : null}
          {req.data ? (
            <p className="ax-small" role="status" data-testid="request-created">
              Request sent ({req.data.status}). Track it under <Link to="/data/access-requests">access requests</Link>.
            </p>
          ) : null}
        </form>
      </div>
    </Card>
  );
}
