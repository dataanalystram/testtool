import { Fragment, useState } from "react";
import { ApiError } from "@/api/client";
import type { Explanation, Label, LinkAnnotation } from "@/api/live";
import { absoluteTime, compactJson, LABEL_TEXT, moneyList, relativeTime, shortId } from "./format";

const LABEL_HINT: Record<Label, string> = {
  FACT: "Stated by a source system; counts in totals",
  DERIVED: "Deterministic formula over facts; counts in totals",
  INFERRED: "Rule whose premise is a judgement; never counted in totals",
  PREDICTED: "Model output; never counted in totals",
};

/**
 * Certainty mark for an M4 result label: the fill of the square encodes certainty (solid = fact, half =
 * derived, outline = inferred, dotted = predicted), colour is redundant. `data-label` lets tests and
 * assistive tooling read it without parsing text.
 */
export function LabelBadge({ label }: { label: Label | string | null | undefined }) {
  if (!label) return <span className="ax-muted">—</span>;
  const l = (["FACT", "DERIVED", "INFERRED", "PREDICTED"].includes(label) ? label : "INFERRED") as Label;
  return (
    <span className={`ax-cert ax-cert--${l.toLowerCase()}`} data-label={l} data-testid="label-badge" title={LABEL_HINT[l]}>
      <span className="ax-cert__mark" aria-hidden="true" />
      {LABEL_TEXT[l]}
    </span>
  );
}

/** Access markings: outlined classification tags, visually distinct from provenance and status. */
export function Markings({ m }: { m: readonly string[] | null | undefined }) {
  if (!m || m.length === 0) return <span className="ax-muted">none</span>;
  return (
    <span data-testid="markings" className="ax-markings">
      {m.map((x) => (
        <span key={x} className="ax-marking" title={`Marking: only people cleared for ${x} can see this`}>
          {x}
        </span>
      ))}
    </span>
  );
}

/** One money value: ISO code in Slate, grouped exact amount, tabular figures. Text reads "EUR 48,000.00". */
export function Money({ text }: { text: string }) {
  const m = /^(-?)([A-Z]{3}) (.*)$/.exec(text);
  if (!m) return <span className="ax-money">{text}</span>;
  return (
    <span className="ax-money">
      {m[1]}
      <span className="ax-ccy">{m[2]}</span> {m[3]}
    </span>
  );
}

export function MoneyCell({ m, testId }: { m: Record<string, number> | null | undefined; testId?: string }) {
  const l = moneyList(m);
  return (
    <span data-testid={testId} className="ax-moneylist">
      {l.length ? l.map((t) => <Money key={t} text={t} />) : "—"}
    </span>
  );
}

/** A timestamp: relative in the UI, absolute on hover, machine value in dateTime. Never raw ISO. */
export function When({ iso, testId }: { iso: string | null | undefined; testId?: string }) {
  if (!iso) return <span className="ax-muted">—</span>;
  return (
    <time dateTime={iso} title={absoluteTime(iso)} className="ax-when" data-testid={testId}>
      {relativeTime(iso)}
    </time>
  );
}

const UUID_RE = /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i;

/** Text that may contain UUIDs (diff targets, recipients): each UUID renders as a short id, the rest unchanged. */
export function IdsInText({ text }: { text: string }) {
  const parts = text.split(UUID_RE);
  if (parts.length === 1) return <>{text}</>;
  return (
    <>
      {parts.map((p, i) => (i % 2 === 1 ? <IdText key={i} id={p} copy={false} /> : p ? <Fragment key={i}>{p}</Fragment> : null))}
    </>
  );
}

/** A long id shown as its first 8 characters with a copy button; screen readers and the title get the full id. */
export function IdText({ id, testId, copy = true }: { id: string | null | undefined; testId?: string; copy?: boolean }) {
  const [copied, setCopied] = useState(false);
  if (!id) return <span className="ax-muted">—</span>;
  const short = shortId(id);
  return (
    <span className="ax-id" title={id} data-testid={testId}>
      <code aria-hidden="true">{short === id ? id : `${short}…`}</code>
      <span className="ax-visually-hidden">{id}</span>
      {copy && short !== id && typeof navigator !== "undefined" && navigator.clipboard ? (
        <button
          type="button"
          className="ax-id__copy"
          onClick={() => {
            void navigator.clipboard.writeText(id).then(() => setCopied(true));
          }}
        >
          <span aria-hidden="true">{copied ? "✓" : "⧉"}</span>
          <span className="ax-visually-hidden">{copied ? "Copied" : "Copy id"}</span>
        </button>
      ) : null}
    </span>
  );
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
        <strong>Not counted in any total:</strong> {links.length} inferred / predicted link{links.length === 1 ? "" : "s"}:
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
