import { Badge, Card, DataTable } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useLiveApi, type ConcentrationByCurrency, type CustomerExposure, type ExpansionSignal, type Formula, type Insight, type MarginRisk, type MetricSummary, type RenewalRisk } from "@/api/live";
import { ExplanationBlock, LabelBadge, Markings, Money, MoneyCell, NonFactLinks, Problem } from "@/live/common";
import { absoluteTime, basisPoints, displayName, formatMinor, moneyList, statusText } from "@/live/format";
import { Loading } from "@/ontology/common";

function useAnalysis() {
  const live = useLiveApi();
  return useQuery({ queryKey: ["intel", "analysis"], queryFn: ({ signal }) => live.analysis(signal), retry: false, staleTime: 30_000 });
}

export function LabelLegend() {
  return (
    <div className="ax-certlegend" data-testid="label-legend">
      <ul aria-label="What the certainty marks mean">
        <li>
          <LabelBadge label="FACT" /> <span>source value</span>
        </li>
        <li>
          <LabelBadge label="DERIVED" /> <span>formula over facts</span>
        </li>
        <li>
          <LabelBadge label="INFERRED" /> <span>rule with a judgement</span>
        </li>
        <li>
          <LabelBadge label="PREDICTED" /> <span>model output</span>
        </li>
      </ul>
      <p>Only fact and derived values feed totals. Inferred and predicted values are shown beside them, never added.</p>
    </div>
  );
}

function Visibility() {
  const live = useLiveApi();
  const q = useQuery({ queryKey: ["intel", "questions"], queryFn: ({ signal }) => live.questions(signal), retry: false, staleTime: 30_000 });
  if (q.error) return <Problem error={q.error} what="Visibility" />;
  if (!q.data) return null;
  const v = q.data.q5_visibility;
  return (
    <Card title="What these numbers are computed from" actions={<span className="ax-muted ax-small">Trimmed by the API to your access</span>}>
      <dl className="ax-dl ax-small" data-testid="intel-visibility">
        <dt>Objects considered</dt>
        <dd>{v.objects_considered}</dd>
        <dt>Types not visible to you</dt>
        <dd data-testid="intel-hidden-types">{v.not_visible_types.length ? v.not_visible_types.join(", ") : "none"}</dd>
        <dt>Your markings</dt>
        <dd>
          <Markings m={v.caller_markings} />
        </dd>
      </dl>
      <p className="ax-small ax-muted">{v.statement}</p>
    </Card>
  );
}

function ExposureTable({ rows }: { rows: CustomerExposure[] }) {
  return (
    <div data-testid="intel-exposure">
      <DataTable
        caption={`Financial exposure for ${rows.length} customers visible to you`}
        rowKey={(r: CustomerExposure) => r.customer_id}
        rows={rows}
        columns={[
          { key: "c", header: "Customer", render: (r) => <span data-testid="intel-customer">{displayName(r.customer)}</span> },
          {
            key: "o",
            header: "Overdue",
            render: (r) => (
              <span className="ax-inline">
                <MoneyCell m={r.overdue.value} testId="intel-overdue" /> <LabelBadge label={r.overdue.label} />
              </span>
            ),
          },
          {
            key: "r",
            header: "Contract value at risk",
            render: (r) => (
              <span className="ax-inline">
                <MoneyCell m={r.contract_value_at_risk.value} testId="intel-at-risk" /> <LabelBadge label={r.contract_value_at_risk.label} />
              </span>
            ),
          },
          { key: "m", header: "Markings", render: (r) => <Markings m={r.markings} /> },
          {
            key: "x",
            header: "Explanation",
            render: (r) => (
              <div>
                <ExplanationBlock e={r.overdue.explanation} summary="Overdue" />
                <ExplanationBlock e={r.contract_value_at_risk.explanation} summary="At risk" />
                {r.incomplete_inputs.length > 0 && <p className="ax-small ax-muted">Withheld inputs (not counted as zero): {r.incomplete_inputs.length}</p>}
                <NonFactLinks links={r.non_fact_links} />
              </div>
            ),
          },
        ]}
      />
    </div>
  );
}

function Concentration({ rows, note }: { rows: ConcentrationByCurrency[]; note: string }) {
  return (
    <div data-testid="intel-concentration">
      <DataTable
        caption="Revenue concentration by currency"
        rowKey={(r: ConcentrationByCurrency) => r.currency}
        rows={rows}
        columns={[
          { key: "c", header: "Currency", render: (r) => r.currency },
          { key: "t", header: "Visible ARR", render: (r) => <Money text={formatMinor(r.total_arr_minor, r.currency)} /> },
          { key: "s", header: "Top customer share", render: (r) => `${basisPoints(r.top_share_bp)}, ${displayName(r.top_customer)}` },
          { key: "h", header: "HHI", render: (r) => basisPoints(r.hhi_bp) },
          { key: "l", header: "Label", render: (r) => <LabelBadge label={r.label} /> },
          { key: "x", header: "Explanation", render: (r) => <ExplanationBlock e={r.explanation} summary="Formula" /> },
        ]}
      />
      <p className="ax-small ax-muted">{note}</p>
    </div>
  );
}

function Margin({ rows }: { rows: MarginRisk[] }) {
  return (
    <DataTable
      caption="Margin at risk by contract"
      rowKey={(r: MarginRisk) => r.contract_id}
      rows={rows}
      columns={[
        { key: "c", header: "Contract", render: (r) => `${displayName(r.contract)}, ${displayName(r.customer)}` },
        { key: "p", header: "Overrun", render: (r) => `${r.overrun_pct}%` },
        { key: "a", header: "Margin at risk", render: (r) => <Money text={formatMinor(r.margin_at_risk_minor, r.currency)} /> },
        { key: "l", header: "Label", render: (r) => <LabelBadge label={r.label} /> },
        {
          key: "x",
          header: "Explanation",
          render: (r) => (
            <div>
              <ExplanationBlock e={r.explanation} summary="Formula" />
              <NonFactLinks links={r.non_fact_links} />
            </div>
          ),
        },
      ]}
    />
  );
}

export function FormulaRegistry() {
  const live = useLiveApi();
  const q = useQuery({ queryKey: ["intel", "formulas"], queryFn: ({ signal }) => live.formulas(signal), retry: false, staleTime: 300_000 });
  return (
    <Card title="Formulas (version 1)">
      {q.error ? <Problem error={q.error} what="Formulas" /> : null}
      <ul className="ax-formulas" data-testid="formula-list">
        {(q.data?.formulas ?? []).map((f: Formula) => (
          <li key={f.id} data-testid="formula" data-formula={f.id}>
            <details>
              <summary>
                <span className="ax-formula__title">{f.title}</span> <code>{f.id}</code> <span className="ax-muted">v{f.version}</span> <LabelBadge label={f.label} />
              </summary>
              <p className="ax-small">{f.definition}</p>
            </details>
          </li>
        ))}
      </ul>
    </Card>
  );
}

export function MetricsList() {
  const live = useLiveApi();
  const q = useQuery({ queryKey: ["intel", "metrics"], queryFn: ({ signal }) => live.metrics(signal), retry: false });
  return (
    <Card title="Metric definitions" actions={<code className="ax-muted">axiom.metric/v1</code>}>
      {q.error ? <Problem error={q.error} what="Metrics" /> : null}
      {q.data && (
        <div data-testid="metric-list">
          <DataTable
            caption={`${q.data.metrics.length} metric definitions`}
            rowKey={(m: MetricSummary) => m.name}
            rows={q.data.metrics}
            columns={[
              { key: "n", header: "Metric", render: (m) => <span data-testid="metric-name">{m.display_name}</span> },
              { key: "s", header: "Source type", render: (m) => <code>{m.source}</code> },
              { key: "v", header: "Latest", render: (m) => `v${m.latest_version}` },
              {
                key: "c",
                header: "Certification",
                render: (m) => (
                  <span data-testid="metric-cert" data-certified={m.latest_certified_version !== null ? "true" : "false"}>
                    {m.latest_certified_version !== null ? (
                      <Badge tone="success">Certified v{m.latest_certified_version}</Badge>
                    ) : (
                      <Badge>Not certified</Badge>
                    )}
                  </span>
                ),
              },
            ]}
          />
          <p className="ax-small ax-muted">Certification is one-way and by someone other than the author; it is recorded per version.</p>
        </div>
      )}
    </Card>
  );
}

/** Financial Intelligence on the REAL M4 API: exposure, concentration and margin with formulas and labels. */
export function FinancialIntelligence() {
  const a = useAnalysis();
  const an = a.data?.analysis;
  return (
    <div className="ax-stack" data-testid="intel-financial" data-real="true">
      {a.isLoading && <Loading label="Computing over what you can see" />}
      {a.error ? <Problem error={a.error} what="Analysis" /> : null}
      {an && (
        <>
          <p className="ax-small ax-muted" data-testid="intel-asof">
            Computed <time dateTime={an.as_of}>{absoluteTime(an.as_of)}</time> over {an.objects_considered} objects visible to you
          </p>
          <LabelLegend />
          <ExposureTable rows={an.exposure} />
          <Concentration rows={an.concentration.by_currency} note={an.concentration.note} />
          <Margin rows={an.margin} />
        </>
      )}
      <Visibility />
      <div className="ax-grid2">
        <FormulaRegistry />
        <MetricsList />
      </div>
    </div>
  );
}

function InsightRow({ i, onOpen, active }: { i: Insight; onOpen: () => void; active: boolean }) {
  const amounts = moneyList(i.amounts);
  return (
    <li className={active ? "ax-row is-selected" : "ax-row"} data-testid="insight-row" data-kind={i.kind} data-label={i.label}>
      <button type="button" className="ax-row__main" onClick={onOpen} aria-current={active ? "true" : undefined}>
        <span className={`ax-kind ax-kind--${i.kind === "risk" ? "risk" : "agent_draft"}`} aria-hidden="true" />
        <span className="ax-row__body">
          <span className="ax-row__top">
            <span className="ax-row__title">{displayName(i.title)}</span>
            {amounts.length > 0 && <Money text={amounts[0] ?? ""} />}
          </span>
          <span className="ax-row__meta">
            <span className={i.kind === "risk" ? "ax-row__kindtxt ax-row__kindtxt--risk" : "ax-row__kindtxt"}>{i.kind === "risk" ? statusText(`${i.severity} risk`) : "Opportunity"}</span>
            <span className="ax-row__source">{displayName(i.subject.name)}</span>
            <code className="ax-row__source">{i.formula_id}</code>
            {i.score !== undefined && <span>score {i.score}</span>}
          </span>
        </span>
      </button>
      <div className="ax-row__actions">
        <LabelBadge label={i.label} />
      </div>
    </li>
  );
}

function CustomerPanel({ id }: { id: string }) {
  const live = useLiveApi();
  const q = useQuery({ queryKey: ["intel", "customer", id], queryFn: ({ signal }) => live.customer(id, signal), retry: false });
  if (q.isLoading) return <Loading label="Explaining" />;
  if (q.error) return <Problem error={q.error} what="Customer" />;
  const c = q.data;
  if (!c) return null;
  return (
    <article className="ax-detail" data-testid="intel-customer-panel" aria-label={`Intelligence for ${c.customer}`}>
      <h3 className="ax-detail__title">{displayName(c.customer)}</h3>
      {c.renewal && (
        <section className="ax-detail__section">
          <h4 className="ax-detail__h">
            Renewal risk {c.renewal.score}/100 ({c.renewal.band}) <LabelBadge label={c.renewal.label} />
          </h4>
          <ul className="ax-small" data-testid="renewal-signals">
            {c.renewal.signals.map((s) => (
              <li key={s.id}>
                +{s.points} {s.statement} <LabelBadge label={s.label} />
              </li>
            ))}
          </ul>
          {c.renewal.predictions.length > 0 ? (
            <div data-testid="predictions">
              <p className="ax-small">
                <strong>Predictions (never added to scores or amounts):</strong>
              </p>
              <ul className="ax-small">
                {c.renewal.predictions.map((p, n) => (
                  <li key={n}>
                    <LabelBadge label={p.label} /> {p.statement}
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="ax-small ax-muted">No model predictions (no prediction model is deployed).</p>
          )}
          <ExplanationBlock e={c.renewal.explanation} />
          <NonFactLinks links={c.renewal.non_fact_links} />
        </section>
      )}
      {c.exposure && (
        <section className="ax-detail__section">
          <h4 className="ax-detail__h">Exposure</h4>
          <p className="ax-small">
            <span className="ax-inline">
              Overdue <MoneyCell m={c.exposure.overdue.value} /> <LabelBadge label={c.exposure.overdue.label} />
            </span>
            <br />
            <span className="ax-inline">
              At risk <MoneyCell m={c.exposure.contract_value_at_risk.value} /> <LabelBadge label={c.exposure.contract_value_at_risk.label} />
            </span>
          </p>
          <NonFactLinks links={c.exposure.non_fact_links} />
        </section>
      )}
      {c.expansion && (
        <section className="ax-detail__section">
          <h4 className="ax-detail__h">
            Expansion signal <LabelBadge label={c.expansion.label} />
          </h4>
          <p className="ax-small">
            Utilisation {basisPoints(c.expansion.utilisation_bp)}, health score {c.expansion.health_score}
          </p>
        </section>
      )}
      <p className="ax-small ax-muted">Markings on this view: {c.insights.flatMap((i) => i.markings).filter((m, n, a) => a.indexOf(m) === n).join(", ") || "none"}</p>
    </article>
  );
}

/** Risk Intelligence on the REAL M4 API: insights, renewal risk and expansion, with a per-customer explanation. */
export function RiskIntelligence() {
  const live = useLiveApi();
  const ins = useQuery({ queryKey: ["intel", "insights"], queryFn: ({ signal }) => live.insights(signal), retry: false, staleTime: 30_000 });
  const a = useAnalysis();
  const [open, setOpen] = useState<string | null>(null);
  const items = ins.data?.items ?? [];
  const risks = items.filter((i) => i.kind === "risk");
  const opps = items.filter((i) => i.kind === "opportunity");
  const renewal: RenewalRisk[] = a.data?.analysis.renewal ?? [];
  const expansion: ExpansionSignal[] = a.data?.analysis.expansion ?? [];
  return (
    <div className="ax-stack" data-testid="intel-risk" data-real="true">
      <LabelLegend />
      {ins.isLoading && <Loading label="Loading insights" />}
      {ins.error ? <Problem error={ins.error} what="Insights" /> : null}
      <div className="ax-grid2">
        <Card title={`Risks (${risks.length})`}>
          {risks.length === 0 ? (
            <p className="ax-muted">No risks visible to you.</p>
          ) : (
            <ul className="ax-feed" aria-label="Risk insights" data-testid="risk-insights">
              {risks.map((i) => (
                <InsightRow key={i.id} i={i} active={open === i.subject.object_id} onOpen={() => setOpen(i.subject.object_id)} />
              ))}
            </ul>
          )}
        </Card>
        <Card title={`Opportunities (${opps.length})`}>
          {opps.length === 0 ? (
            <p className="ax-muted">No opportunities visible to you.</p>
          ) : (
            <ul className="ax-feed" aria-label="Opportunity insights" data-testid="opportunity-insights">
              {opps.map((i) => (
                <InsightRow key={i.id} i={i} active={open === i.subject.object_id} onOpen={() => setOpen(i.subject.object_id)} />
              ))}
            </ul>
          )}
        </Card>
      </div>
      {open && <CustomerPanel id={open} />}
      {a.error ? <Problem error={a.error} what="Analysis" /> : null}
      <DataTable
        caption="Renewal risk (F-RISK-RENEWAL)"
        rowKey={(r: RenewalRisk) => r.customer_id}
        rows={renewal}
        columns={[
          {
            key: "c",
            header: "Customer",
            render: (r) => (
              <button type="button" className="ax-linkbtn" onClick={() => setOpen(r.customer_id)} data-testid="renewal-customer">
                {r.customer}
              </button>
            ),
          },
          { key: "s", header: "Score", render: (r) => `${r.score}/100` },
          { key: "b", header: "Band", render: (r) => <Badge tone={r.band === "high" ? "danger" : r.band === "medium" ? "warning" : "info"}>{r.band}</Badge> },
          { key: "l", header: "Label", render: (r) => <LabelBadge label={r.label} /> },
          { key: "m", header: "Markings", render: (r) => <Markings m={r.markings} /> },
        ]}
      />
      <DataTable
        caption="Expansion signals (F-OPP-EXPANSION)"
        rowKey={(r: ExpansionSignal) => r.customer_id}
        rows={expansion}
        columns={[
          { key: "c", header: "Customer", render: (r) => r.customer },
          { key: "u", header: "Utilisation", render: (r) => basisPoints(r.utilisation_bp) },
          { key: "h", header: "Health", render: (r) => r.health_score },
          { key: "l", header: "Label", render: (r) => <LabelBadge label={r.label} /> },
        ]}
      />
    </div>
  );
}
