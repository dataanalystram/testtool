import { Badge, Card, Spinner, type BadgeTone } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { useApi } from "@/api/ApiContext";
import { ApiError } from "@/api/client";
import { useOntologyApi, type Assertion, type ObjectTypeDef, type OntologyDefinition } from "@/api/ontology";
import { canAuthorOntology, missingMarkings, typeLabel } from "./access";

const ASSERTION_TONE: Record<Assertion, BadgeTone> = { fact: "success", inferred: "warning", predicted: "info" };
const ASSERTION_TEXT: Record<Assertion, string> = { fact: "Fact", inferred: "Inferred", predicted: "Predicted" };

/** Fact = stated by a system of record; inferred = derived by a deterministic rule; predicted = model output. */
export function AssertionBadge({ a, confidence }: { a: Assertion | string; confidence?: number | null }) {
  const key = (["fact", "inferred", "predicted"].includes(a) ? a : "inferred") as Assertion;
  return (
    <span className={`ax-assert ax-assert--${key}`} data-assertion={key}>
      <Badge tone={ASSERTION_TONE[key]}>
        {ASSERTION_TEXT[key]}
        {confidence !== null && confidence !== undefined ? ` · ${Math.round(confidence * 100)}%` : ""}
      </Badge>
    </span>
  );
}

export function ApiProblem({ error, what }: { error: unknown; what: string }) {
  const e = error instanceof ApiError ? error : null;
  const msg =
    e?.status === 404
      ? "Not found, or not visible to you."
      : e?.status === 403
        ? "You are not authorised for this."
        : (e?.problem?.detail ?? e?.message ?? "Something went wrong.");
  return (
    <p className="ax-error" role="alert" data-testid="api-problem">
      {what}: {msg}
      {e ? ` (HTTP ${e.status}${e.code ? `, ${e.code}` : ""}; correlation id ` : ""}
      {e ? <code>{e.requestId}</code> : null}
      {e ? ")" : null}
    </p>
  );
}

export function Loading({ label }: { label: string }) {
  return <Spinner label={label} />;
}

/** The caller as axiom-api validated it (GET /v1/me): roles, markings and the authoring hint. */
export function useAccess() {
  const api = useApi();
  const q = useQuery({ queryKey: ["me"], queryFn: ({ signal }) => api.me(signal), retry: false, staleTime: 60_000 });
  return useMemo(() => {
    const roles = q.data?.data.roles ?? [];
    // OD-10: markings come from the API (validated groups claim), never from client-side role parsing.
    const markings = [...(q.data?.data.markings ?? [])].sort();
    return { loading: q.isLoading, error: q.error, roles, markings, canAuthor: canAuthorOntology(roles) };
  }, [q.data, q.isLoading, q.error]);
}

export function useOntology() {
  const api = useOntologyApi();
  return useQuery({ queryKey: ["ontology", "current"], queryFn: ({ signal }) => api.current(signal), staleTime: 30_000 });
}

export function typeIndex(def: OntologyDefinition | null | undefined): Map<string, ObjectTypeDef> {
  return new Map((def?.object_types ?? []).map((t) => [t.api_name, t]));
}

/**
 * "What you can see": the caller's markings, exact visible counts per type from the API, and the types
 * whose instances are hidden from them by markings. Hidden types never show an instance count.
 */
export function AccessLens({ compact = false }: { compact?: boolean }) {
  const api = useOntologyApi();
  const access = useAccess();
  const onto = useOntology();
  const counts = useQuery({ queryKey: ["ontology", "counts"], queryFn: ({ signal }) => api.counts(signal) });
  const types = onto.data?.definition?.object_types ?? [];
  const hidden = types.filter((t) => missingMarkings(t, access.markings).length > 0);
  const total = Object.values(counts.data?.counts_visible ?? {}).reduce((a, b) => a + b, 0);
  return (
    <Card title="What you can see" actions={<Badge tone="info">Security-trimmed by the API</Badge>} className="ax-lens">
      <div data-testid="access-lens">
        {access.loading || counts.isLoading || onto.isLoading ? <Loading label="Checking your access" /> : null}
        {counts.error ? <ApiProblem error={counts.error} what="Visible counts" /> : null}
        <dl className="ax-dl">
          <dt>Markings you hold</dt>
          <dd data-testid="lens-markings">{access.markings.length ? access.markings.map((m) => <Badge key={m}>{m}</Badge>) : <span>none</span>}</dd>
          <dt>Objects visible to you</dt>
          <dd data-testid="lens-total">{counts.data ? total : "—"}</dd>
          {hidden.length > 0 && (
            <>
              <dt>Types hidden from you</dt>
              <dd data-testid="lens-hidden-types">
                {hidden.map((t) => (
                  <Badge key={t.api_name} tone="warning">
                    {typeLabel(t)} (needs {missingMarkings(t, access.markings).join(", ")})
                  </Badge>
                ))}
              </dd>
            </>
          )}
        </dl>
        {!compact && counts.data && (
          <ul className="ax-countlist" aria-label="Visible objects per type">
            {types
              .filter((t) => !hidden.includes(t))
              .map((t) => (
                <li key={t.api_name} data-testid={`lens-count-${t.api_name}`}>
                  <span>{typeLabel(t)}</span> <strong>{counts.data.counts_visible[t.api_name] ?? 0}</strong>
                </li>
              ))}
          </ul>
        )}
        <p className="ax-muted ax-small">
          Objects you are not authorised to see are left out entirely, with their links: they are not shown as masked placeholders, and every count above is
          a count of what you can see.
        </p>
      </div>
    </Card>
  );
}
