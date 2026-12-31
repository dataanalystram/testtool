import { Badge, type BadgeTone } from "@axiom/ui";
import { Fragment } from "react";
import { ApiError } from "@/api/client";
import type { Explanation, Label, LinkAnnotation } from "@/api/live";
import { compactJson, LABEL_TEXT, moneyList } from "./format";

const LABEL_TONE: Record<Label, BadgeTone> = { FACT: "success", DERIVED: "info", INFERRED: "warning", PREDICTED: "neutral" };

/** M4 result label. `data-label` lets tests and assistive tooling read it without parsing text. */
export function LabelBadge({ label }: { label: Label | string | null | undefined }) {
  if (!label) return <span className="ax-muted">—</span>;
  const l = (["FACT", "DERIVED", "INFERRED", "PREDICTED"].includes(label) ? label : "INFERRED") as Label;
  return (
    <span className="ax-label-badge" data-label={l} data-testid="label-badge">
      <Badge tone={LABEL_TONE[l]}>{LABEL_TEXT[l]}</Badge>
    </span>
  );
}

export function Markings({ m }: { m: readonly string[] | null | undefined }) {
  if (!m || m.length === 0) return <span className="ax-muted">none</span>;
  return (
    <span data-testid="markings">
      {m.map((x) => (
        <Badge key={x} tone="warning">
          {x}
        </Badge>
      ))}
    </span>
  );
}

export function MoneyCell({ m, testId }: { m: Record<string, number> | null | undefined; testId?: string }) {
  const l = moneyList(m);
  return <span data-testid={testId}>{l.length ? l.join(" · ") : "—"}</span>;
}

/**
 * The server's problem+json, shown as-is: title, detail, code, status and the correlation id. Used where
 * the refusal itself is the information (MFA, separation of duties, stale version), so it is never masked.
 */
export function Problem({ error, what }: { error: unknown; what: string }) {
  const e = error instanceof ApiError ? error : null;
  const detail = e?.problem?.detail ?? e?.problem?.title ?? e?.message ?? (error instanceof Error ? error.message : "Something went wrong.");
  return (
    <div className="ax-error" role="alert" data-testid="api-problem" data-status={e?.status ?? ""} data-code={e?.code ?? ""}>
      <strong>{what} refused by the server.</strong> {detail}
      {e ? (
        <span className="ax-muted ax-small">
          {" "}
          (HTTP {e.status}
          {e.code ? `, ${e.code}` : ""}; correlation id <code>{e.requestId}</code>)
        </span>
      ) : null}
    </div>
  );
}

/** A formula explanation: statement, parameters, typed inputs (each with its label) and evidence ids. */
export function ExplanationBlock({ e, summary = "How this was calculated" }: { e: Explanation | null | undefined; summary?: string }) {
  if (!e) return null;
  return (
    <details className="ax-explain" data-testid="explanation" data-formula={e.formula_id}>
      <summary>
        {summary} <code>{e.formula_id}</code> v{e.formula_version} <LabelBadge label={e.label} />
      </summary>
      <p>{e.statement}</p>
      {e.parameters && Object.keys(e.parameters).length > 0 && (
        <dl className="ax-dl ax-small">
          {Object.entries(e.parameters).map(([k, v]) => (
            <Fragment key={k}>
              <dt>{k}</dt>
              <dd>
                <code>{typeof v === "string" ? v : JSON.stringify(v)}</code>
              </dd>
            </Fragment>
          ))}
        </dl>
      )}
      {e.inputs.length > 0 && (
        <ul className="ax-small" aria-label="Inputs">
          {e.inputs.slice(0, 50).map((i, n) => (
            <li key={`${i.object_id}-${i.property ?? ""}-${n}`}>
              {i.object_type}
              {i.property ? `.${i.property}` : ""}
              {i.value !== undefined ? ` = ${typeof i.value === "string" ? i.value : JSON.stringify(i.value)}` : ""} <LabelBadge label={i.label} />
            </li>
          ))}
          {e.inputs.length > 50 && <li className="ax-muted">… {e.inputs.length - 50} more inputs</li>}
        </ul>
      )}
      <p className="ax-muted ax-small">Evidence records cited: {e.evidence.length}</p>
    </details>
  );
}

/** INFERRED / PREDICTED links the engine saw and did NOT follow; shown apart from every total. */
export function NonFactLinks({ links }: { links: LinkAnnotation[] | null | undefined }) {
  if (!links || links.length === 0) return null;
  return (
    <div className="ax-nonfact" data-testid="non-fact-links">
      <p className="ax-small">
        <strong>Not counted in any total</strong> — {links.length} inferred / predicted link{links.length === 1 ? "" : "s"}:
      </p>
      <ul className="ax-small">
        {links.map((l) => (
          <li key={l.link_id}>
            <LabelBadge label={l.label} /> <code>{l.link_type}</code> {l.statement}
            {l.confidence !== undefined ? ` (confidence ${Math.round(l.confidence * 100)}%)` : ""}
          </li>
        ))}
      </ul>
    </div>
  );
}

export function JsonBlock({ v, label }: { v: unknown; label: string }) {
  return (
    // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
    <pre className="ax-json" aria-label={label} tabIndex={0}>
      {compactJson(v)}
    </pre>
  );
}
