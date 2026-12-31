import { PageHeader } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router";
import { useOntologyApi } from "@/api/ontology";
import { objectTitle, typeLabel } from "./access";
import { ApiProblem, AssertionBadge, Loading, typeIndex, useOntology } from "./common";
import { ObjectPicker } from "./ObjectPicker";

const MAX_DEPTH = 6;

/** Shortest visible path between two objects (GET /v1/objects/{id}/path/{to}). "No visible path" and a hidden endpoint look the same. */
export function PathView() {
  const api = useOntologyApi();
  const onto = useOntology();
  const idx = typeIndex(onto.data?.definition);
  const [params, setParams] = useSearchParams();
  const from = params.get("from");
  const to = params.get("to");
  // Functional update: two quick picks must not overwrite each other from a stale render's params.
  const set = (k: string, v: string) =>
    setParams(
      (prev) => {
        const n = new URLSearchParams(prev);
        n.set(k, v);
        return n;
      },
      { replace: true },
    );
  const path = useQuery({
    queryKey: ["ontology", "path", from, to],
    queryFn: ({ signal }) => api.path(from ?? "", to ?? "", { depth: MAX_DEPTH }, signal),
    enabled: !!from && !!to,
    retry: false,
  });
  // Link and object details for the path: the visible neighbourhood of the start, to the path's length.
  const hood = useQuery({
    queryKey: ["ontology", "path-hood", from, path.data?.nodes.length],
    queryFn: ({ signal }) => api.graph(from ?? "", { depth: Math.max(1, (path.data?.nodes.length ?? 2) - 1), maxNodes: 2000 }, signal),
    enabled: !!path.data,
  });
  const node = (id: string) => hood.data?.nodes.find((n) => n.id === id);
  const edge = (id: string) => hood.data?.edges.find((e) => e.id === id);

  return (
    <div className="ax-stack" data-testid="path-view" data-real="true">
      <PageHeader title="Path finder" description="How two objects you can see are connected, using only links you can see." />
      <div className="ax-grid2">
        <ObjectPicker label="From" value={from} onPick={(id) => set("from", id)} testId="path-from" defaultType="customer" />
        <ObjectPicker label="To" value={to} onPick={(id) => set("to", id)} testId="path-to" defaultType="project" />
      </div>
      {path.isLoading && <Loading label="Finding a path" />}
      {path.error ? <ApiProblem error={path.error} what={`Path (up to ${MAX_DEPTH} hops)`} /> : null}
      {path.data && (
        <ol className="ax-path" data-testid="path-result" aria-label={`Path with ${path.data.edges.length} links`}>
          {path.data.nodes.map((id, i) => {
            const n = node(id);
            const e = i < path.data.edges.length ? edge(path.data.edges[i] ?? "") : undefined;
            return (
              <li key={`${id}-${i}`} className="ax-path__step">
                <Link to={`/ontology/entities?id=${id}`} className="ax-path__node">
                  {n ? objectTitle(n, idx.get(n.object_type)?.title_property) : `${id.slice(0, 8)}…`}
                </Link>{" "}
                <span className="ax-muted">{n ? typeLabel(idx.get(n.object_type), n.object_type) : ""}</span>
                {e && (
                  <div className="ax-path__edge">
                    ↓ <code>{e.link_type}</code> {e.source === id ? "(forward)" : "(inverse)"} <AssertionBadge a={e.assertion} confidence={e.confidence} />
                  </div>
                )}
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}
