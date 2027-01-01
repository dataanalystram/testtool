import { Badge, type BadgeTone } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { useCatalogApi, type AssetSummary } from "@/api/catalog";
import { ApiProblem } from "@/ontology/common";

const CERT_TONE: Record<string, BadgeTone> = { certified: "success", deprecated: "warning", draft: "neutral" };

export function CertBadge({ c }: { c: string }) {
  return (
    <span data-testid="cert-badge" data-cert={c}>
      <Badge tone={CERT_TONE[c] ?? "neutral"}>{c === "certified" ? "Certified" : c === "deprecated" ? "Deprecated" : "Draft"}</Badge>
    </span>
  );
}

export function ClassBadge({ c }: { c: string }) {
  const tone: BadgeTone = c === "restricted" ? "danger" : c === "confidential" ? "warning" : "info";
  return <Badge tone={tone}>{c}</Badge>;
}

export function typeText(t: string): string {
  return t.replace(/_/g, " ");
}

/** Pick a visible catalog asset by server search (security-trimmed). Mirrors the ontology ObjectPicker. */
export function AssetPicker({ label, value, onPick, testId }: { label: string; value: string | null; onPick: (id: string) => void; testId: string }) {
  const api = useCatalogApi();
  const id = useId();
  const [q, setQ] = useState("");
  const [dq, setDq] = useState("");
  useEffect(() => {
    const t = window.setTimeout(() => setDq(q.trim()), 250);
    return () => window.clearTimeout(t);
  }, [q]);
  const r = useQuery({ queryKey: ["catalog", "pick", dq], queryFn: ({ signal }) => api.search({ q: dq || undefined, limit: 8 }, signal) });
  const settled = q.trim() === dq && !r.isFetching;
  return (
    <div className="ax-picker" data-testid={testId} data-query={dq} data-settled={settled ? "true" : "false"}>
      <label htmlFor={id} className="ax-label">
        {label}
      </label>
      <input id={id} className="ax-input" type="search" value={q} onChange={(e) => setQ(e.target.value)} autoComplete="off" placeholder="Search assets you can see" />
      {r.error ? <ApiProblem error={r.error} what="Search" /> : null}
      <ul className="ax-picker__list" aria-label={`${label}: matches`} aria-busy={!settled}>
        {(r.data?.items ?? []).map((a: AssetSummary) => (
          <li key={a.id}>
            <button type="button" className="ax-result" aria-pressed={value === a.id} onClick={() => onPick(a.id)} data-testid={`${testId}-option`}>
              <span className="ax-result__title">{a.name}</span>
              <span className="ax-result__meta">
                {typeText(a.asset_type)} <code>{a.qualified_name}</code>
              </span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
