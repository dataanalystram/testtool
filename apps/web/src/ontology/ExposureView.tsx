import { Badge, Card, DataTable } from "@axiom/ui";
import { useQueries, useQuery } from "@tanstack/react-query";
import { useId, useMemo, useState } from "react";
import { Link } from "react-router";
import { useOntologyApi, type CustomerExposure, type Finding } from "@/api/ontology";
import { formatMinor, humanize, objectTitle } from "./access";
import { ApiProblem, AssertionBadge, Loading, useAccess } from "./common";

function money(m: Record<string, number>): string {
  const e = Object.entries(m);
  return e.length ? e.map(([c, v]) => formatMinor(v, c)).join(" + ") : "—";
}

function FindingList({ items, testId }: { items: Finding[]; testId: string }) {
  if (items.length === 0) return <p className="ax-muted">None visible to you.</p>;
  return (
    <ul className="ax-list" data-testid={testId}>
      {items.map((f, i) => (
        <li key={`${f.rule}-${i}`} className="ax-finding" data-label={f.label}>
          <AssertionBadge a={f.label} confidence={f.confidence} /> <span className="ax-muted">rule {f.rule}</span> {f.statement}
        </li>
      ))}
    </ul>
  );
}

/**
 * Financial exposure (use case of the M1 directive) on the REAL API, GET /v1/usecases/customer-exposure.
 * Answers the five questions over what the caller may see; every finding is labelled fact / inferred /
 * predicted, and predictions are never counted as exposure.
 */
export function ExposureView() {
  const api = useOntologyApi();
  const access = useAccess();
  const dateId = useId();
  const [asOf, setAsOf] = useState("");
  const q = useQuery({ queryKey: ["ontology", "exposure", asOf], queryFn: ({ signal }) => api.exposure(asOf || undefined, signal), retry: false });
  const r = q.data;
  const ids = useMemo(() => {
    if (!r) return [];
    return [...new Set(r.exposed_customers.flatMap((c) => [...c.affected_contracts, ...c.contributing_projects]))];
  }, [r]);
  const evIds = useMemo(() => (r ? [...new Set(r.exposed_customers.flatMap((c) => c.evidence_ids))] : []), [r]);
  const objs = useQueries({ queries: ids.map((id) => ({ queryKey: ["ontology", "object", id], queryFn: ({ signal }: { signal: AbortSignal }) => api.object(id, signal), retry: false })) });
  const evs = useQueries({ queries: evIds.map((id) => ({ queryKey: ["ontology", "evidence", id], queryFn: ({ signal }: { signal: AbortSignal }) => api.evidence(id, signal), retry: false })) });
  const name = (id: string) => {
    const d = objs[ids.indexOf(id)]?.data;
    return d ? objectTitle(d.object) : `${id.slice(0, 8)}…`;
  };
  const contractRows = r ? r.exposed_customers.flatMap((c) => c.affected_contracts.map((k) => ({ c, k }))) : [];
  const projectRows = r ? r.exposed_customers.flatMap((c) => c.contributing_projects.map((p) => ({ c, p }))) : [];

  return (
    <div className="ax-stack" data-testid="exposure-view" data-real="true">
      <Card
        title="Financial exposure"
        actions={
          <span className="ax-inline">
            {r?.synthetic_data && <Badge tone="warning">Synthetic data</Badge>}
            <Badge tone="info">Security-trimmed for you</Badge>
          </span>
        }
      >
        <div className="ax-inline">
          <label htmlFor={dateId} className="ax-label">
            As of
          </label>
          <input id={dateId} type="date" className="ax-input" value={asOf} onChange={(e) => setAsOf(e.target.value)} />
          {r && <span className="ax-muted">Evaluated for {r.as_of} over {r.objects_considered} objects you can see.</span>}
        </div>
        <p className="ax-legend ax-small">
          <AssertionBadge a="fact" /> stated by a system of record · <AssertionBadge a="inferred" /> derived by a deterministic rule ·{" "}
          <AssertionBadge a="predicted" /> model output, never counted as exposure
        </p>
      </Card>
      {q.isLoading && <Loading label="Evaluating exposure" />}
      {q.error ? <ApiProblem error={q.error} what="Financial exposure" /> : null}
      {r && (
        <>
          <section aria-labelledby="q1" className="ax-stack">
            <h2 id="q1" className="ax-h2">
              1. Which customers have financial exposure?
            </h2>
            <DataTable
              caption="Customers with exposure"
              rowKey={(c: CustomerExposure) => c.customer_id}
              rows={r.exposed_customers}
              columns={[
                {
                  key: "c",
                  header: "Customer",
                  render: (c) => (
                    <Link to={`/ontology/entities?id=${c.customer_id}`} data-testid="exposure-customer">
                      {c.customer}
                    </Link>
                  ),
                },
                {
                  key: "o",
                  header: "Overdue (fact)",
                  render: (c) => <span data-testid="exposure-overdue">{money(c.overdue_by_currency)}</span>,
                },
                { key: "v", header: "Contract value at risk (inferred)", render: (c) => money(c.contract_value_at_risk_by_currency) },
                { key: "n", header: "Findings", render: (c) => c.findings.length },
                {
                  key: "g",
                  header: "Graph",
                  render: (c) => <Link to={`/ontology/graph?focus=${c.customer_id}`}>Explore</Link>,
                },
              ]}
            />
            {r.exposed_customers.map((c) => (
              <details key={c.customer_id} className="ax-details">
                <summary>Why: {c.customer}</summary>
                <FindingList items={c.findings} testId={`findings-${c.customer_id}`} />
              </details>
            ))}
          </section>

          <section aria-labelledby="q2" className="ax-stack">
            <h2 id="q2" className="ax-h2">
              2. Which contracts are affected?
            </h2>
            <DataTable
              caption="Affected contracts"
              rowKey={(x) => `${x.c.customer_id}-${x.k}`}
              rows={contractRows}
              columns={[
                { key: "k", header: "Contract", render: (x) => <Link to={`/ontology/entities?id=${x.k}`}>{name(x.k)}</Link> },
                { key: "c", header: "Customer", render: (x) => x.c.customer },
                {
                  key: "why",
                  header: "Because",
                  render: (x) => (
                    <span className="ax-inline">
                      {x.c.findings
                        .filter((f) => f.object_ids.includes(x.k))
                        .map((f, i) => (
                          <span key={i}>
                            <AssertionBadge a={f.label} /> {f.rule}
                          </span>
                        ))}
                    </span>
                  ),
                },
              ]}
            />
          </section>

          <section aria-labelledby="q3" className="ax-stack">
            <h2 id="q3" className="ax-h2">
              3. Which projects and dependencies contribute?
            </h2>
            <DataTable
              caption="Contributing projects (including transitive dependencies)"
              rowKey={(x) => `${x.c.customer_id}-${x.p}`}
              rows={projectRows}
              columns={[
                { key: "p", header: "Project", render: (x) => <Link to={`/ontology/entities?id=${x.p}`}>{name(x.p)}</Link> },
                { key: "c", header: "Customer", render: (x) => x.c.customer },
                {
                  key: "f",
                  header: "Finding",
                  render: (x) => (
                    <span className="ax-inline">
                      {x.c.findings
                        .filter((f) => f.object_ids.includes(x.p))
                        .map((f, i) => (
                          <span key={i}>
                            <AssertionBadge a={f.label} confidence={f.confidence} /> {f.statement}
                          </span>
                        ))}
                    </span>
                  ),
                },
                { key: "path", header: "Path", render: (x) => <Link to={`/ontology/path?from=${x.c.customer_id}&to=${x.p}`}>Show path</Link> },
              ]}
            />
          </section>

          <section aria-labelledby="q4" className="ax-stack">
            <h2 id="q4" className="ax-h2">
              4. What source evidence supports it?
            </h2>
            {evIds.length === 0 ? (
              <p className="ax-muted">No evidence visible to you.</p>
            ) : (
              <ul className="ax-list" data-testid="exposure-evidence">
                {evIds.map((id, i) => {
                  const e = evs[i]?.data;
                  return (
                    <li key={id}>
                      <Link to={`/ontology/evidence/${id}`}>{e ? `${e.source_system} · ${e.source_object} · ${e.source_id}` : `${id.slice(0, 8)}…`}</Link>
                      {e?.synthetic && <span className="ax-muted"> (synthetic)</span>}
                    </li>
                  );
                })}
              </ul>
            )}
            <h3 className="ax-h3">Predictions (shown, never counted as exposure)</h3>
            <FindingList items={r.predictions} testId="exposure-predictions" />
          </section>

          <section aria-labelledby="q5" className="ax-stack" data-testid="exposure-authorised">
            <h2 id="q5" className="ax-h2">
              5. What are you authorised to see?
            </h2>
            <dl className="ax-dl">
              <div className="ax-dl__row">
                <dt>Your markings</dt>
                <dd>{access.markings.length ? access.markings.join(", ") : "none"}</dd>
              </div>
              <div className="ax-dl__row">
                <dt>Object types hidden from you</dt>
                <dd data-testid="exposure-hidden-types">{r.not_visible_types.length ? r.not_visible_types.map(humanize).join(", ") : "none"}</dd>
              </div>
              <div className="ax-dl__row">
                <dt>Properties redacted for you</dt>
                <dd>
                  {Object.keys(r.redacted_properties).length
                    ? Object.entries(r.redacted_properties)
                        .map(([t, ps]) => `${humanize(t)}: ${ps.join(", ")}`)
                        .join("; ")
                    : "none"}
                </dd>
              </div>
              <div className="ax-dl__row">
                <dt>Objects considered</dt>
                <dd>{r.objects_considered} (visible to you only)</dd>
              </div>
            </dl>
            {r.not_visible_types.length > 0 && (
              <p className="ax-warn" role="note">
                Figures above exclude what you cannot see. Someone with more access may see more exposure; no hidden amount is estimated or implied here.
              </p>
            )}
          </section>
        </>
      )}
    </div>
  );
}
