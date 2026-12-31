import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { useOntologyApi } from "@/api/ontology";
import { objectTitle, typeLabel } from "./access";
import { ApiProblem, typeIndex, useOntology } from "./common";

/** Pick a visible object by searching visible values (server search). */
export function ObjectPicker({ label, value, onPick, testId, defaultType }: { label: string; value: string | null; onPick: (id: string) => void; testId: string; defaultType?: string }) {
  const api = useOntologyApi();
  const onto = useOntology();
  const idx = typeIndex(onto.data?.definition);
  const id = useId();
  const [q, setQ] = useState("");
  const [dq, setDq] = useState("");
  useEffect(() => {
    const t = window.setTimeout(() => setDq(q.trim()), 250);
    return () => window.clearTimeout(t);
  }, [q]);
  const r = useQuery({
    queryKey: ["ontology", "pick", dq, defaultType ?? ""],
    queryFn: ({ signal }) => api.search({ q: dq || undefined, type: dq ? undefined : defaultType, limit: 8 }, signal),
  });
  // Settled = the list shown is the server's answer for what is typed now (debounce done, no fetch in flight).
  const settled = q.trim() === dq && !r.isFetching;
  return (
    <div className="ax-picker" data-testid={testId} data-query={dq} data-settled={settled ? "true" : "false"}>
      <label htmlFor={id} className="ax-label">
        {label}
      </label>
      <input id={id} className="ax-input" type="search" value={q} onChange={(e) => setQ(e.target.value)} autoComplete="off" placeholder="Search visible objects" />
      {r.error ? <ApiProblem error={r.error} what="Search" /> : null}
      <ul className="ax-picker__list" aria-label={`${label}: matches`} aria-busy={!settled}>
        {(r.data?.items ?? []).map((o) => (
          <li key={o.id}>
            <button type="button" className="ax-result" aria-pressed={value === o.id} onClick={() => onPick(o.id)} data-testid={`${testId}-option`}>
              <span className="ax-result__title">{objectTitle(o, idx.get(o.object_type)?.title_property)}</span>
              <span className="ax-result__meta">{typeLabel(idx.get(o.object_type), o.object_type)}</span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
