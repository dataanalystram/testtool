import { Badge, Button, Card, DataTable } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useId, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useOntologyApi, type Direction, type OntologyLink, type OntologyObject } from "@/api/ontology";
import { useTheme } from "@/theme/theme";
import { formatValue, humanize, objectTitle, truncate, typeLabel } from "./access";
import { ApiProblem, AssertionBadge, Loading, typeIndex, useOntology } from "./common";
import { EXPAND_ALL_CAP, emptyGraph, frontier, mergeSubgraph, type GraphState } from "./graphModel";
import { ObjectPicker } from "./ObjectPicker";
import { defaultEdgeLabelMode, provenanceLabel, type EdgeLabelMode } from "./graphLabels";
import { OntologyGraphCanvas, type CanvasEdge, type CanvasNode } from "./OntologyGraphCanvas";

const LABEL_MODES: Record<EdgeLabelMode, string> = { all: "all links", selected: "selected object", off: "off" };
const NEXT_MODE: Record<EdgeLabelMode, EdgeLabelMode> = { all: "selected", selected: "off", off: "all" };

const PER_HOP_NODES = 50;

/**
 * Knowledge Graph (research rec 8) on the REAL API: opens one hop up and down from a focus object, `+`
 * expands a node, Expand all is capped, clicking a link opens its details beside the graph. Only what the
 * API returned for this caller is drawn: hidden objects and their links never reach the browser.
 */
export function GraphExplorer() {
  const api = useOntologyApi();
  const onto = useOntology();
  const idx = typeIndex(onto.data?.definition);
  const { resolved } = useTheme();
  const [params, setParams] = useSearchParams();
  const focus = params.get("focus");
  const direction = (params.get("dir") as Direction | null) ?? "both";
  const [g, setG] = useState<GraphState | null>(null);
  const [busy, setBusy] = useState(false);
  const [capped, setCapped] = useState(false);
  const [sel, setSel] = useState<{ kind: "node" | "edge"; id: string } | null>(null);
  // Link names are listed in the table and the details panel; on a busy canvas only the selected object's links are labelled.
  const [edgeLabelPref, setEdgeLabels] = useState<EdgeLabelMode | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const dirId = useId();

  const first = useQuery({
    queryKey: ["ontology", "graph", focus, direction],
    queryFn: ({ signal }) => api.graph(focus ?? "", { depth: 1, direction, maxNodes: PER_HOP_NODES }, signal),
    enabled: !!focus,
    retry: false,
  });

  useEffect(() => {
    if (focus && first.data) {
      setG(mergeSubgraph(emptyGraph(focus), focus, first.data));
      setCapped(false);
      setSel({ kind: "node", id: focus });
    } else setG(null);
  }, [focus, first.data]);

  const expand = useCallback(
    async (id: string) => {
      if (!g) return;
      setBusy(true);
      setErr(null);
      try {
        const sub = await api.graph(id, { depth: 1, direction, maxNodes: PER_HOP_NODES });
        setG((cur) => (cur ? mergeSubgraph(cur, id, sub) : cur));
      } catch (e) {
        setErr(e);
      } finally {
        setBusy(false);
      }
    },
    [api, g, direction],
  );

  const expandAll = useCallback(async () => {
    if (!g) return;
    setBusy(true);
    setErr(null);
    let cur = g;
    try {
      while (cur.nodes.size < EXPAND_ALL_CAP) {
        const next = frontier(cur)[0];
        if (!next) break;
        cur = mergeSubgraph(cur, next, await api.graph(next, { depth: 1, direction, maxNodes: PER_HOP_NODES }));
      }
      setCapped(cur.nodes.size >= EXPAND_ALL_CAP && frontier(cur).length > 0);
      setG(cur);
    } catch (e) {
      setErr(e);
      setG(cur);
    } finally {
      setBusy(false);
    }
  }, [api, g, direction]);

  const typeKeys = useMemo(() => (onto.data?.definition?.object_types ?? []).map((t) => t.api_name), [onto.data]);
  const title = useCallback((o: OntologyObject | undefined) => (o ? objectTitle(o, idx.get(o.object_type)?.title_property) : "?"), [idx]);
  const canvasNodes: CanvasNode[] = useMemo(
    () => (g ? [...g.nodes.values()].map((n) => ({ id: n.id, label: `${truncate(title(n), 28)}\n${typeLabel(idx.get(n.object_type), n.object_type)}`, typeKey: n.object_type, hop: g.hop.get(n.id) ?? 1, focus: n.id === g.focus })) : []),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [g],
  );
  const edgeLabels = edgeLabelPref ?? defaultEdgeLabelMode(g ? g.edges.size : 0);
  const linkTypes = onto.data?.definition?.link_types;
  const linkName = useCallback((api: string) => typeLabel(linkTypes?.find((l) => l.api_name === api), api), [linkTypes]);
  const canvasEdges: CanvasEdge[] = useMemo(() => (g ? [...g.edges.values()].map((e) => ({ id: e.id, source: e.source, target: e.target, label: linkName(e.link_type), assertion: e.assertion })) : []), [g, linkName]);

  const setParam = (k: string, v: string | null) =>
    setParams((prev) => {
      const n = new URLSearchParams(prev);
      if (v) n.set(k, v);
      else n.delete(k);
      return n;
    });

  const nodeRows = g ? [...g.nodes.values()].sort((a, b) => (g.hop.get(a.id) ?? 0) - (g.hop.get(b.id) ?? 0)) : [];
  const edgeRows = g ? [...g.edges.values()] : [];
  const selNode = sel?.kind === "node" ? g?.nodes.get(sel.id) : undefined;
  const selEdge = sel?.kind === "edge" ? g?.edges.get(sel.id) : undefined;

  return (
    <div className="ax-stack" data-testid="knowledge-graph" data-real="true" data-busy={busy ? "true" : "false"} data-frontier={g ? frontier(g).length : -1}>
      <div className="ax-graph-toolbar">
        <ObjectPicker label="Focus object" value={focus} onPick={(id) => setParam("focus", id)} testId="graph-focus-picker" defaultType="customer" />
        <div className="ax-stack ax-graph-controls">
          <label htmlFor={dirId} className="ax-label">
            Direction
          </label>
          <select id={dirId} className="ax-input" value={direction} onChange={(e) => setParam("dir", e.target.value === "both" ? null : e.target.value)}>
            <option value="both">One hop up and down</option>
            <option value="incoming">Upstream only (links into this object)</option>
            <option value="outgoing">Downstream only (links out of this object)</option>
          </select>
          <div className="ax-inline">
            <Button onClick={() => void expandAll()} disabled={!g || busy} data-testid="expand-all">
              Expand all (up to {EXPAND_ALL_CAP})
            </Button>
            <Button variant="ghost" onClick={() => setEdgeLabels(NEXT_MODE[edgeLabels])} data-testid="edge-label-mode" data-mode={edgeLabels}>
              Link labels: {LABEL_MODES[edgeLabels]}
            </Button>
          </div>
        </div>
      </div>
      <p className="ax-legend ax-small">
        <span className="ax-legend__item ax-legend__fact">Fact, stated by a source system</span>
        <span className="ax-legend__item ax-legend__inferred">Inferred, derived by a rule</span>
        <span className="ax-legend__item ax-legend__predicted">Predicted, model output</span>
        <span>Objects you may not see are never drawn, nor their links.</span>
      </p>
      {!focus && <p className="ax-muted">Pick a focus object to open its neighbourhood.</p>}
      {first.isLoading && <Loading label="Loading the neighbourhood" />}
      {first.error ? <ApiProblem error={first.error} what="Graph" /> : null}
      {err ? <ApiProblem error={err} what="Expanding" /> : null}
      {busy && <Loading label="Expanding" />}
      {capped && (
        <p className="ax-warn" role="status" data-testid="expand-capped">
          Expand all stopped at {EXPAND_ALL_CAP} objects. Expand individual objects to go further.
        </p>
      )}
      {g?.truncated && <p className="ax-warn" role="status">The API capped one of the neighbourhoods; not every visible link is shown.</p>}
      {g && (
        <div className="ax-graph-layout">
          <div className="ax-graph-canvas-wrap">
            <OntologyGraphCanvas
              nodes={canvasNodes}
              edges={canvasEdges}
              types={typeKeys}
              dark={resolved === "dark"}
              edgeLabels={edgeLabels}
              selected={sel?.id ?? null}
              label={`Knowledge graph around ${title(g.nodes.get(g.focus))}: ${g.nodes.size} objects and ${g.edges.size} links you can see. The same data is listed in the tables below.`}
              onSelectNode={(id) => setSel({ kind: "node", id })}
              onSelectEdge={(id) => setSel({ kind: "edge", id })}
            />
            <p className="ax-small ax-muted ax-graph-caption" data-testid="graph-stats">
              {g.nodes.size} objects and {g.edges.size} links visible to you
            </p>
          </div>
          <aside className="ax-graph-side" aria-label="Selection details" data-testid="graph-side">
            {selEdge && g ? (
              <EdgeDetails e={selEdge} g={g} title={title} linkName={linkName} />
            ) : selNode ? (
              <Card title={title(selNode)} actions={<Badge tone="info">{typeLabel(idx.get(selNode.object_type), selNode.object_type)}</Badge>}>
                <div className="ax-inline ax-actions">
                  <Button size="sm" onClick={() => void expand(selNode.id)} disabled={busy || g?.expanded.has(selNode.id)} data-testid="expand-node">
                    {g?.expanded.has(selNode.id) ? "Expanded" : "+ Expand"}
                  </Button>
                  <Link className="ax-btn ax-btn--secondary ax-btn--sm" to={`/ontology/entities?id=${selNode.id}`}>
                    Open in explorer
                  </Link>
                  {selNode.id !== focus && (
                    <Button size="sm" variant="ghost" onClick={() => setParam("focus", selNode.id)}>
                      Refocus here
                    </Button>
                  )}
                </div>
                <dl className="ax-dl">
                  {Object.entries(selNode.properties)
                    .slice(0, 8)
                    .map(([k, v]) => (
                      <div key={k} className="ax-dl__row">
                        <dt>{k}</dt>
                        <dd>{formatValue(v)}</dd>
                      </div>
                    ))}
                  {selNode.redacted_fields.map((k) => (
                    <div key={k} className="ax-dl__row">
                      <dt>{k}</dt>
                      <dd>
                        <Badge tone="warning">Redacted for you</Badge>
                      </dd>
                    </div>
                  ))}
                </dl>
              </Card>
            ) : (
              <p className="ax-muted">Select an object or a link.</p>
            )}
          </aside>
        </div>
      )}
      {g && (
        <>
          <DataTable
            caption={`Objects in the graph (${nodeRows.length})`}
            rowKey={(n: OntologyObject) => n.id}
            rows={nodeRows}
            columns={[
              {
                key: "t",
                header: "Object",
                render: (n) => (
                  <button type="button" className="ax-linkbtn" onClick={() => setSel({ kind: "node", id: n.id })} data-testid="node-row">
                    {title(n)}
                  </button>
                ),
              },
              { key: "ty", header: "Type", render: (n) => typeLabel(idx.get(n.object_type), n.object_type) },
              { key: "h", header: "Hops", render: (n) => g.hop.get(n.id) ?? "?" },
              {
                key: "x",
                header: "Expand",
                render: (n) => (
                  <Button size="sm" variant="ghost" onClick={() => void expand(n.id)} disabled={busy || g.expanded.has(n.id)}>
                    {g.expanded.has(n.id) ? "Expanded" : "+ Expand"}
                    <span className="ax-vh"> {title(n)}</span>
                  </Button>
                ),
              },
            ]}
          />
          <DataTable
            caption={`Links in the graph (${edgeRows.length})`}
            rowKey={(e: OntologyLink) => e.id}
            rows={edgeRows}
            columns={[
              { key: "s", header: "From", render: (e) => title(g.nodes.get(e.source)) },
              {
                key: "l",
                header: "Link",
                render: (e) => (
                  <button type="button" className="ax-linkbtn" onClick={() => setSel({ kind: "edge", id: e.id })} data-testid="edge-row">
                    {linkName(e.link_type)}
                  </button>
                ),
              },
              { key: "t", header: "To", render: (e) => title(g.nodes.get(e.target)) },
              { key: "a", header: "Assertion", render: (e) => <AssertionBadge a={e.assertion} confidence={e.confidence} /> },
            ]}
          />
        </>
      )}
    </div>
  );
}

function EdgeDetails({ e, g, title, linkName }: { e: OntologyLink; g: GraphState; title: (o: OntologyObject | undefined) => string; linkName: (api: string) => string }) {
  const onto = useOntology();
  const lt = onto.data?.definition?.link_types.find((l) => l.api_name === e.link_type);
  const prov = e.provenance && typeof e.provenance === "object" ? Object.entries(e.provenance) : [];
  return (
    <Card title="Link details" actions={<AssertionBadge a={e.assertion} confidence={e.confidence} />}>
      <div data-testid="edge-details">
        <dl className="ax-dl">
          <div className="ax-dl__row">
            <dt>Link type</dt>
            <dd>
              {linkName(e.link_type)}
              {lt?.forward_name ? <span className="ax-muted"> ({lt.forward_name} / {lt.inverse_name ?? "no inverse name"})</span> : null}
            </dd>
          </div>
          <div className="ax-dl__row">
            <dt>From</dt>
            <dd>{title(g.nodes.get(e.source))}</dd>
          </div>
          <div className="ax-dl__row">
            <dt>To</dt>
            <dd>{title(g.nodes.get(e.target))}</dd>
          </div>
          {lt && (
            <div className="ax-dl__row">
              <dt>Cardinality</dt>
              <dd>{lt.cardinality.replace(/_/g, " ")}</dd>
            </div>
          )}
          {e.confidence !== null && (
            <div className="ax-dl__row">
              <dt>Confidence</dt>
              <dd>{Math.round(e.confidence * 100)}%</dd>
            </div>
          )}
          {prov.map(([k, v]) => (
            <div key={k} className="ax-dl__row">
              <dt>{provenanceLabel(k)}</dt>
              <dd>{k === "method" && typeof v === "string" ? humanize(v) : formatValue(v)}</dd>
            </div>
          ))}
          <div className="ax-dl__row">
            <dt>Evidence</dt>
            <dd>
              {e.evidence_ids.length === 0
                ? "none attached to this link"
                : e.evidence_ids.map((id) => (
                    <Link key={id} to={`/ontology/evidence/${id}`}>
                      {id.slice(0, 8)}…
                    </Link>
                  ))}
            </dd>
          </div>
        </dl>
      </div>
    </Card>
  );
}
