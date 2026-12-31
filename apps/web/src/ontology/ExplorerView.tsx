import { Badge, Button, SplitPane } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { useOntologyApi, type ObjectTypeDef } from "@/api/ontology";
import { formatValue, missingMarkings, objectTitle, typeLabel } from "./access";
import { AccessLens, ApiProblem, Loading, typeIndex, useAccess, useOntology } from "./common";
import { ObjectPreview } from "./ObjectPreview";

const FAV_KEY = "axiom.ontology.favourite-types";

function readFavs(): string[] {
  try {
    const v: unknown = JSON.parse(window.localStorage.getItem(FAV_KEY) ?? "[]");
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function useDebounced<T>(v: T, ms: number): T {
  const [d, setD] = useState(v);
  useEffect(() => {
    const t = window.setTimeout(() => setD(v), ms);
    return () => window.clearTimeout(t);
  }, [v, ms]);
  return d;
}

/**
 * Entity Explorer (research rec 7, Object Explorer pattern) on the REAL API: type groups with favourites,
 * type-ahead that suggests types and properties before objects, server search over values you may see,
 * and a preview split. Search matches only visible, post-redaction values (server-side).
 */
export function ExplorerView() {
  const api = useOntologyApi();
  const access = useAccess();
  const onto = useOntology();
  const [params, setParams] = useSearchParams();
  const selectedId = params.get("id");
  const typeFilter = params.get("type") ?? "";
  const [q, setQ] = useState(params.get("q") ?? "");
  const dq = useDebounced(q.trim(), 250);
  const [favs, setFavs] = useState<string[]>(readFavs);
  const inputId = useId();
  const types = useMemo(() => onto.data?.definition?.object_types ?? [], [onto.data]);
  const idx = typeIndex(onto.data?.definition);
  const counts = useQuery({ queryKey: ["ontology", "counts"], queryFn: ({ signal }) => api.counts(signal) });
  const results = useQuery({
    queryKey: ["ontology", "search", typeFilter, dq],
    queryFn: ({ signal }) => api.search({ type: typeFilter || undefined, q: dq || undefined, limit: 50 }, signal),
  });

  useEffect(() => {
    try {
      window.localStorage.setItem(FAV_KEY, JSON.stringify(favs));
    } catch {
      /* UI preference only */
    }
  }, [favs]);

  const set = (k: string, v: string | null) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    setParams(next, { replace: k !== "id" });
  };

  const suggestions = useMemo(() => {
    const s = dq.toLowerCase();
    if (!s) return { types: [] as ObjectTypeDef[], props: [] as Array<{ t: ObjectTypeDef; p: string }> };
    const ts = types.filter((t) => t.api_name.includes(s) || typeLabel(t).toLowerCase().includes(s)).slice(0, 5);
    const ps = types.flatMap((t) => t.properties.filter((p) => p.api_name.includes(s)).map((p) => ({ t, p: p.api_name }))).slice(0, 6);
    return { types: ts, props: ps };
  }, [dq, types]);

  const visibleTypes = types.filter((t) => missingMarkings(t, access.markings).length === 0);
  const hiddenTypes = types.filter((t) => missingMarkings(t, access.markings).length > 0);
  const favTypes = visibleTypes.filter((t) => favs.includes(t.api_name));
  const facet = useMemo(() => {
    const m = new Map<string, number>();
    for (const o of results.data?.items ?? []) m.set(o.object_type, (m.get(o.object_type) ?? 0) + 1);
    return [...m.entries()];
  }, [results.data]);

  const typeButton = (t: ObjectTypeDef) => (
    <li key={t.api_name} className="ax-typenav__item">
      <button type="button" className="ax-linkbtn" aria-pressed={typeFilter === t.api_name} onClick={() => set("type", typeFilter === t.api_name ? null : t.api_name)}>
        {typeLabel(t)} <span className="ax-muted">{counts.data?.counts_visible[t.api_name] ?? 0}</span>
      </button>
      <button
        type="button"
        className="ax-iconbtn"
        aria-label={favs.includes(t.api_name) ? `Remove ${typeLabel(t)} from favourites` : `Add ${typeLabel(t)} to favourites`}
        aria-pressed={favs.includes(t.api_name)}
        onClick={() => setFavs((f) => (f.includes(t.api_name) ? f.filter((x) => x !== t.api_name) : [...f, t.api_name]))}
      >
        {favs.includes(t.api_name) ? "★" : "☆"}
      </button>
    </li>
  );

  const primary = (
    <div className="ax-stack ax-pad" data-testid="entity-explorer" data-real="true">
      <form role="search" onSubmit={(e) => e.preventDefault()} className="ax-stack">
        <label htmlFor={inputId} className="ax-label">
          Search objects, types and properties
        </label>
        <input id={inputId} className="ax-input" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="e.g. customer, overdue, C-n-2026" data-testid="explorer-search" autoComplete="off" />
      </form>
      {(suggestions.types.length > 0 || suggestions.props.length > 0) && (
        <section aria-label="Type and property suggestions" className="ax-suggest" data-testid="type-suggestions">
          {suggestions.types.map((t) => (
            <Button key={t.api_name} size="sm" variant="ghost" onClick={() => set("type", t.api_name)}>
              Type: {typeLabel(t)}
            </Button>
          ))}
          {suggestions.props.map(({ t, p }) => (
            <Button key={`${t.api_name}.${p}`} size="sm" variant="ghost" onClick={() => set("type", t.api_name)}>
              Property: {typeLabel(t)}.{p}
            </Button>
          ))}
        </section>
      )}
      <nav aria-label="Object types" className="ax-typenav">
        {favTypes.length > 0 && (
          <>
            <h2 className="ax-sidenav__heading">Favourites</h2>
            <ul>{favTypes.map(typeButton)}</ul>
          </>
        )}
        <h2 className="ax-sidenav__heading">Types you can see</h2>
        <ul>{visibleTypes.map(typeButton)}</ul>
        {hiddenTypes.length > 0 && (
          <>
            <h2 className="ax-sidenav__heading">Hidden from you</h2>
            <ul data-testid="hidden-type-list">
              {hiddenTypes.map((t) => (
                <li key={t.api_name} className="ax-muted ax-typenav__item">
                  {typeLabel(t)} · needs {missingMarkings(t, access.markings).join(", ")}
                </li>
              ))}
            </ul>
          </>
        )}
      </nav>
      <section aria-labelledby={`${inputId}-res`} className="ax-stack">
        <h2 id={`${inputId}-res`} className="ax-h2">
          Results{" "}
          {results.data && (
            <span className="ax-muted" data-testid="results-total">
              {results.data.total_visible} visible
            </span>
          )}
          {typeFilter && (
            <Button size="sm" variant="ghost" onClick={() => set("type", null)}>
              Clear type filter: {typeLabel(idx.get(typeFilter), typeFilter)}
            </Button>
          )}
        </h2>
        {facet.length > 1 && (
          <p className="ax-inline ax-small" aria-label="Result types">
            {facet.map(([t, n]) => (
              <Badge key={t}>
                {typeLabel(idx.get(t), t)} {n}
              </Badge>
            ))}
          </p>
        )}
        {results.isLoading && <Loading label="Searching" />}
        {results.error ? <ApiProblem error={results.error} what="Search" /> : null}
        <ul className="ax-results" data-testid="results">
          {(results.data?.items ?? []).map((o) => {
            const t = idx.get(o.object_type);
            const extra = Object.entries(o.properties).filter(([k]) => k !== "name" && k !== t?.title_property).slice(0, 2);
            return (
              <li key={o.id}>
                <button type="button" className="ax-result" aria-current={selectedId === o.id ? "true" : undefined} onClick={() => set("id", o.id)} data-testid="result-row">
                  <span className="ax-result__title">{objectTitle(o, t?.title_property)}</span>
                  <span className="ax-result__meta">
                    {typeLabel(t, o.object_type)}
                    {extra.map(([k, v]) => ` · ${k}: ${formatValue(v)}`).join("")}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
        {results.data && results.data.items.length === 0 && <p className="ax-muted">No visible objects match.</p>}
      </section>
    </div>
  );

  const secondary = (
    <div className="ax-stack ax-pad">
      {selectedId ? (
        <>
          <Button size="sm" variant="ghost" className="ax-mobile-only" onClick={() => set("id", null)}>
            ← Back to results
          </Button>
          <ObjectPreview id={selectedId} />
        </>
      ) : (
        <AccessLens />
      )}
    </div>
  );

  return <SplitPane label="Resize results and preview" primary={primary} secondary={secondary} initial={420} storageKey="axiom.split.explorer" mobileView={selectedId ? "secondary" : "primary"} />;
}
