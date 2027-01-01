import { Badge, Button, Card, DataTable, type BadgeTone } from "@axiom/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useLiveApi, type ContractVersion, type LedgerEntry, type OutcomeReport, type OutcomeVersion } from "@/api/live";
import { LabelBadge, Markings, Money, Problem, When } from "@/live/common";
import { absoluteTime, bucketRows, displayName, formatDecimal, formatMinor, statusText, type BucketRow } from "@/live/format";
import { Loading } from "@/ontology/common";
import { useMfa } from "@/agents/DraftReview";

const STATUS_TONE: Record<string, BadgeTone> = {
  verified: "success",
  target_met_unverified: "info",
  in_progress: "info",
  at_risk: "warning",
  breached: "danger",
  not_measured: "neutral",
};

function ProgressBar({ bp }: { bp: number | null }) {
  if (bp === null) return <span className="ax-muted">not measured</span>;
  const pct = Math.max(0, Math.min(100, bp / 100));
  return (
    <span className="ax-progress" data-testid="outcome-progress" data-bp={bp}>
      <meter min={0} max={100} value={pct} aria-label="Progress to target">
        {pct.toFixed(0)}%
      </meter>{" "}
      {(bp / 100).toFixed(1)}%
    </span>
  );
}

function OutcomeDetail({ name }: { name: string }) {
  const live = useLiveApi();
  const q = useQuery({ queryKey: ["outcomes", "report", name], queryFn: ({ signal }) => live.outcome(name, signal), retry: false });
  if (q.isLoading) return <Loading label="Loading outcome" />;
  if (q.error) return <Problem error={q.error} what="Outcome" />;
  const r: OutcomeReport | undefined = q.data;
  if (!r) return null;
  const p = r.progress;
  const a = r.attribution;
  const s = r.outcome.spec;
  return (
    <article className="ax-detail" data-testid="outcome-detail" aria-label={`Outcome ${displayName(s.title)}`}>
      <h3 className="ax-detail__title">{displayName(s.title)}</h3>
      <div className="ax-inline ax-detail__status">
        <span data-testid="outcome-status" data-status={p.status}>
          <Badge tone={STATUS_TONE[p.status] ?? "neutral"}>{statusText(p.status)}</Badge>
        </span>
        <span className="ax-muted">v{r.outcome.version}</span>
        <Markings m={p.markings} />
      </div>
      <dl className="ax-dl ax-small">
        <dt>KPI</dt>
        <dd>
          <code>{s.kpi.metric}</code>
          <span className="ax-muted">v{s.kpi.metric_version}</span>
          <code>{s.kpi.measure}</code>
        </dd>
        <dt>Direction</dt>
        <dd>{s.direction}</dd>
        <dt>Baseline</dt>
        <dd>
          <UnitValue v={p.baseline.value} unit={s.unit} /> <LabelBadge label={p.baseline.label} />
        </dd>
        <dt>Target</dt>
        <dd>
          <UnitValue v={p.target} unit={s.unit} /> <span className="ax-muted">by {absoluteTime(p.target_by)}</span>
        </dd>
        <dt>Latest</dt>
        <dd data-testid="outcome-latest">
          {p.latest ? (
            <>
              <UnitValue v={p.latest.value} unit={s.unit} /> <LabelBadge label={p.latest.label} /> <When iso={p.latest.observed_at} />
              {p.latest.complete ? "" : " (incomplete inputs)"}
            </>
          ) : (
            "not measured yet"
          )}
        </dd>
        <dt>Progress</dt>
        <dd>
          <ProgressBar bp={p.progress_bp} />
        </dd>
        <dt>Activities</dt>
        <dd>
          {p.actions_completed} completed, {p.actions_failed} failed
          <span className="ax-muted">Activities alone never change the status.</span>
        </dd>
      </dl>
      {p.reasons.length > 0 && (
        <ul className="ax-small" aria-label="Status reasons">
          {p.reasons.map((x) => (
            <li key={x}>{x}</li>
          ))}
        </ul>
      )}
      <section className="ax-detail__section" data-testid="attribution" aria-label="Attribution">
        <h4 className="ax-detail__h">
          Attribution <span className="ax-detail__hnote">{statusText(a.method)}, {a.confidence} confidence</span>
        </h4>
        <dl className="ax-dl ax-small">
          <dt>Measured improvement</dt>
          <dd>
            {a.measured_improvement === null || a.measured_improvement === undefined ? <span className="ax-muted">Not measured yet</span> : <>{formatDecimal(a.measured_improvement)} <LabelBadge label={a.measured_label} /></>}
          </dd>
          <dt>Attributed to actions</dt>
          <dd data-testid="attributed">
            {a.attributed_improvement === null || a.attributed_improvement === undefined ? <span className="ax-muted">Not attributed yet</span> : <>{formatDecimal(a.attributed_improvement)} <LabelBadge label={a.attributed_label} /></>}
          </dd>
          <dt>Window</dt>
          <dd>{a.window_days} days</dd>
        </dl>
        <p className="ax-small ax-muted">An attribution is a causal claim, so it is at best inferred, never fact.</p>
        {a.caveats.length > 0 && (
          <div data-testid="caveats">
            <p className="ax-small">
              <strong>Caveats</strong>
            </p>
            <ul className="ax-small">
              {a.caveats.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
          </div>
        )}
        {a.assumptions.length > 0 && (
          <p className="ax-small">
            <strong>Assumptions</strong>
          </p>
        )}
        {a.assumptions.length > 0 && (
          <ul className="ax-small" aria-label="Assumptions">
            {a.assumptions.map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>
        )}
      </section>
    </article>
  );
}

function LedgerTotals() {
  const live = useLiveApi();
  const t = useQuery({ queryKey: ["outcomes", "totals"], queryFn: ({ signal }) => live.totals(undefined, signal), retry: false });
  const l = useQuery({ queryKey: ["outcomes", "ledger"], queryFn: ({ signal }) => live.ledger(undefined, signal), retry: false });
  const rows = bucketRows(t.data?.totals);
  return (
    <Card title="Value ledger" actions={<span className="ax-muted ax-small">Append-only</span>}>
      {t.error ? <Problem error={t.error} what="Ledger totals" /> : null}
      <div data-testid="ledger-totals">
        <DataTable
          caption="Totals per currency, never converted or mixed across buckets"
          rowKey={(r: BucketRow) => r.currency}
          rows={rows}
          columns={[
            { key: "c", header: "Currency", render: (r) => r.currency },
            { key: "fc", header: "Fact-based, certified", render: (r) => <span data-testid="bucket-fact-certified">{r.factCertified}</span> },
            { key: "fu", header: "Fact-based, not certified", render: (r) => <span data-testid="bucket-fact-uncertified">{r.factUncertified}</span> },
            { key: "e", header: "Estimated (inferred / predicted)", render: (r) => <span data-testid="bucket-estimated">{r.estimated}</span> },
            { key: "n", header: "Entries", render: (r) => r.entries },
          ]}
        />
      </div>
      <p className="ax-small ax-muted">
        Certifying an entry needs a finance approver other than its author, signed in with MFA. Estimates are never added to a fact-based bucket.
      </p>
      {l.error ? <Problem error={l.error} what="Ledger" /> : null}
      {l.data && l.data.entries.length > 0 && (
        <DataTable
          caption={`${l.data.entries.length} ledger entries visible to you`}
          rowKey={(e: LedgerEntry) => e.id}
          rows={l.data.entries}
          columns={[
            { key: "k", header: "Kind", render: (e) => e.kind },
            { key: "o", header: "Outcome", render: (e) => e.outcome },
            { key: "a", header: "Amount", render: (e) => `${e.currency} ${formatDecimal(e.amount)}` },
            { key: "l", header: "Label", render: (e) => <LabelBadge label={e.label} /> },
            { key: "c", header: "Certified", render: (e) => (e.certified ? <Badge tone="success">Certified</Badge> : <Badge>Not certified</Badge>) },
          ]}
        />
      )}
    </Card>
  );
}

function ContractRow({ c }: { c: ContractVersion }) {
  const live = useLiveApi();
  const qc = useQueryClient();
  const approve = useMutation({ mutationFn: () => live.approveContract(c.name, c.version), onSuccess: () => void qc.invalidateQueries({ queryKey: ["outcomes"] }) });
  return (
    <div className="ax-stack ax-small" data-testid="contract-row" data-approved={c.approved ? "true" : "false"}>
      <div className="ax-inline">
        <strong>{displayName(c.spec.title ?? c.name)}</strong> <span className="ax-muted">v{c.version}</span>
        {c.approved ? <Badge tone="success">Approved, binding</Badge> : <Badge tone="warning">Awaiting finance approval, not binding</Badge>}
      </div>
      <dl className="ax-dl ax-small">
        <dt>Outcome</dt>
        <dd>
          <code>{c.spec.outcome}</code> <span className="ax-muted">v{c.spec.outcome_version}</span>
        </dd>
        <dt>Currency</dt>
        <dd>{c.spec.currency}</dd>
        {c.spec.cap ? (
          <>
            <dt>Cap</dt>
            <dd>
              <span className="ax-ccy">{c.spec.currency}</span> {formatDecimal(c.spec.cap)}
            </dd>
          </>
        ) : null}
        {c.spec.billing_period ? (
          <>
            <dt>Billing period</dt>
            <dd>
              {absoluteTime(c.spec.billing_period.start)} to {absoluteTime(c.spec.billing_period.end)}
            </dd>
          </>
        ) : null}
      </dl>
      {!c.approved && (
        <div className="ax-inline">
          <Button size="sm" onClick={() => approve.mutate()} disabled={approve.isPending} data-testid="contract-approve">
            Approve as finance approver
          </Button>
          <span className="ax-muted" data-testid="contract-approval-rule">
            Needs a finance approver who is not the author, signed in with MFA. The server enforces it.
          </span>
        </div>
      )}
      {approve.error ? <Problem error={approve.error} what="Contract approval" /> : null}
    </div>
  );
}

/** A KPI value in its unit: "<CCY>_minor" units render as exact money (integer minor units); others as decimal + unit. */
function UnitValue({ v, unit }: { v: string | null | undefined; unit: string }) {
  const m = /^([A-Z]{3})_minor$/.exec(unit);
  if (m && v !== null && v !== undefined && /^-?\d+(?:\.0+)?$/.test(v.trim())) return <Money text={formatMinor(Number(v.trim().split(".")[0]), m[1] ?? "")} />;
  return (
    <span className="ax-num">
      {formatDecimal(v)} <span className="ax-ccy">{unit}</span>
    </span>
  );
}

/** Outcomes on the REAL M6 API: progress, attribution, value ledger totals and contracts (read). */
export function OutcomesView() {
  const live = useLiveApi();
  const mfa = useMfa();
  const list = useQuery({ queryKey: ["outcomes", "list"], queryFn: ({ signal }) => live.outcomes(signal), retry: false });
  const contracts = useQuery({ queryKey: ["outcomes", "contracts"], queryFn: ({ signal }) => live.contracts(signal), retry: false });
  const [open, setOpen] = useState<string | null>(null);
  const items = list.data?.outcomes ?? [];
  const current = open ?? items[0]?.name ?? null;
  return (
    <div className="ax-stack" data-testid="outcomes-view" data-real="true">
      {list.isLoading && <Loading label="Loading outcomes" />}
      {list.error ? <Problem error={list.error} what="Outcomes" /> : null}
      {list.data && (
        <div className="ax-grid2">
          <Card title={`Outcomes (${items.length})`}>
            {items.length === 0 ? (
              <p className="ax-muted" data-testid="outcomes-empty">
                No outcomes visible to you.
              </p>
            ) : (
              <ul className="ax-feed" aria-label="Outcomes" data-testid="outcome-list">
                {items.map((o: OutcomeVersion) => (
                  <li key={o.id} className={o.name === current ? "ax-row is-selected" : "ax-row"}>
                    <button type="button" className="ax-row__main" onClick={() => setOpen(o.name)} aria-current={o.name === current ? "true" : undefined} data-testid="outcome-row">
                      <span className="ax-row__body">
                        <span className="ax-row__top">
                          <span className="ax-row__title">{displayName(o.spec.title)}</span>
                          <span className="ax-muted ax-small">v{o.version}</span>
                        </span>
                        <span className="ax-row__meta">
                          <code className="ax-row__source">{o.name}</code>
                          <span>{o.spec.direction === "decrease" ? "Lower is better" : o.spec.direction === "increase" ? "Higher is better" : o.spec.direction}</span>
                        </span>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Card>
          {current ? <OutcomeDetail name={current} /> : <p className="ax-muted">Select an outcome.</p>}
        </div>
      )}
      <LedgerTotals />
      <Card title="Outcome contracts">
        {contracts.error ? <Problem error={contracts.error} what="Contracts" /> : null}
        {mfa === false && (
          <p className="ax-small ax-muted" data-testid="mfa-note">
            Your session has no MFA, so the server will refuse approvals and certifications from it.
          </p>
        )}
        {contracts.data && contracts.data.contracts.length === 0 && <p className="ax-muted">No contracts visible to you.</p>}
        <div className="ax-stack">
          {(contracts.data?.contracts ?? []).map((c) => (
            <ContractRow key={c.id} c={c} />
          ))}
        </div>
      </Card>
    </div>
  );
}
