import { Badge, Card, DataTable } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router";
import { useCatalogApi, type AssetSummary } from "@/api/catalog";
import { ApiProblem, Loading } from "@/ontology/common";
import { CertBadge, typeText } from "./common";

/**
 * Business Glossary on the REAL API (GET /v1/catalog/glossaries/{id}, GET /v1/catalog/terms/{id}/assets).
 * The API has no "list glossaries" route yet, so a glossary is opened from a term on an asset (Data
 * Catalog) or by link. Linked assets are security-trimmed: an asset you may not see is not listed or counted.
 */
export function GlossaryView() {
  const api = useCatalogApi();
  const [params, setParams] = useSearchParams();
  const gid = params.get("id");
  const termId = params.get("term");
  const g = useQuery({ queryKey: ["catalog", "glossary", gid], queryFn: ({ signal }) => api.glossary(gid ?? "", signal), enabled: !!gid, retry: false });
  const linked = useQuery({ queryKey: ["catalog", "term-assets", termId], queryFn: ({ signal }) => api.termAssets(termId ?? "", signal), enabled: !!termId, retry: false });
  const pickTerm = (id: string) =>
    setParams((prev) => {
      const n = new URLSearchParams(prev);
      n.set("term", id);
      return n;
    });

  if (!gid) {
    return (
      <div className="ax-stack" data-testid="glossary-view" data-real="true">
        <p className="ax-muted" data-testid="glossary-empty">
          Open a glossary from a term on an asset in the <Link to="/data/catalog">Data Catalog</Link>. (The catalog API does not list glossaries yet.)
        </p>
      </div>
    );
  }
  const tree = g.data;
  const termName = (id: string) => tree?.terms.find((t) => t.id === id)?.name ?? `${id.slice(0, 8)}…`;
  const term = tree?.terms.find((t) => t.id === termId);
  return (
    <div className="ax-stack" data-testid="glossary-view" data-real="true">
      {g.isLoading && <Loading label="Loading glossary" />}
      {g.error ? <ApiProblem error={g.error} what="Glossary" /> : null}
      {tree && (
        <div className="ax-graph-layout">
          <Card title={tree.name}>
            {tree.description && <p className="ax-muted">{tree.description}</p>}
            {[{ id: null as string | null, name: "Uncategorised" }, ...tree.categories].map((c) => {
              const terms = tree.terms.filter((t) => t.category_id === c.id);
              if (terms.length === 0) return null;
              return (
                <section key={c.id ?? "none"} aria-label={`Category ${c.name}`} data-testid="glossary-category">
                  <h3 className="ax-pending__sub">{c.name}</h3>
                  <ul className="ax-picker__list">
                    {terms.map((t) => (
                      <li key={t.id}>
                        <button type="button" className="ax-result" aria-pressed={t.id === termId} onClick={() => pickTerm(t.id)} data-testid="glossary-term">
                          <span className="ax-result__title">{t.name}</span>
                          <span className="ax-result__meta">{t.status}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </section>
              );
            })}
          </Card>
          <aside className="ax-graph-side" aria-label="Term details">
            {term ? (
              <Card title={term.name} actions={<Badge tone="info">{term.status}</Badge>}>
                <div data-testid="term-detail">
                  <p>{term.definition}</p>
                  <h3 className="ax-pending__sub">Related terms</h3>
                  <ul data-testid="term-relations">
                    {tree.relations
                      .filter((r) => r.source_term === term.id || r.target_term === term.id)
                      .map((r) => (
                        <li key={`${r.source_term}-${r.relation}-${r.target_term}`}>
                          {termName(r.source_term)} <em>{r.relation.replace(/_/g, " ")}</em> {termName(r.target_term)}
                        </li>
                      ))}
                  </ul>
                  <h3 className="ax-pending__sub">Linked assets you can see</h3>
                  {linked.isLoading && <Loading label="Loading linked assets" />}
                  {linked.error ? <ApiProblem error={linked.error} what="Linked assets" /> : null}
                  {linked.data && (
                    <DataTable
                      caption={`${linked.data.assets.length} linked assets visible to you`}
                      rowKey={(a: AssetSummary) => a.id}
                      rows={linked.data.assets}
                      columns={[
                        {
                          key: "n",
                          header: "Asset",
                          render: (a) => (
                            <Link to={`/data/catalog?id=${a.id}`} data-testid="term-asset" data-qn={a.qualified_name}>
                              {a.name}
                            </Link>
                          ),
                        },
                        { key: "t", header: "Type", render: (a) => typeText(a.asset_type) },
                        { key: "c", header: "Trust", render: (a) => <CertBadge c={a.certification} /> },
                      ]}
                    />
                  )}
                </div>
              </Card>
            ) : (
              <p className="ax-muted">Select a term.</p>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
