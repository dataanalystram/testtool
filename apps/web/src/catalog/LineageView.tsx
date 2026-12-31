import { Button, Card, DataTable } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useCatalogApi, type LineageEdge, type LineageNode } from "@/api/catalog";
import { ApiProblem, Loading } from "@/ontology/common";
import { OntologyGraphCanvas, type CanvasEdge, type CanvasNode } from "@/ontology/OntologyGraphCanvas";
import { useTheme } from "@/theme/theme";
import { AssetPicker, CertBadge, typeText } from "./common";
import { LINEAGE_EXPAND_ALL_CAP, emptyLineage, levelText, lineageFrontier, mergeLineage, type LineageState } from "./lineageModel";

/**
 * Data Lineage on the REAL API (GET /v1/catalog/assets/{id}/lineage?depth=1). Same behaviour as the
 * Knowledge Graph: one hop upstream and downstream, `+ Expand` per asset, Expand all capped, a table of
 * every asset and edge beside the canvas. Hidden assets never reach the browser (the API omits them and
 * their edges), so they are not drawn, counted or named; the page says so rather than drawing placeholders.
 */
export function LineageView() {
  const api = useCatalogApi();
  const { resolved } = useTheme();
  const [params, setParams] = useSearchParams();
  const focus = params.get("asset");
  const [g, setG] = useState<LineageState | null>(null);
  const [busy, setBusy] = useState(false);
  const [capped, setCapped] = useState(false);
  const [sel, setSel] = useState<{ kind: "node" | "edge"; id: string } | null>(null);
  const [err, setErr] = useState<unknown>(null);

  const first = useQuery({
    queryKey: ["catalog", "lineage", focus],
    queryFn: ({ signal }) => api.lineage(focus ?? "", { depth: 1, direction: "both" }, signal),
    enabled: !!focus,
    retry: false,
  });
  useEffect(() => {
    if (focus && first.data) {
      setG(mergeLineage(emptyLineage(focus), focus, first.data));
      setCapped(false);
      setSel({ kind: "node", id: focus });
    } else setG(null);
  }, [focus, first.data]);

  const expand = useCallback(
    async (id: string) => {
      setBusy(true);
      setErr(null);
      try {
        const r = await api.lineage(id, { depth: 1, direction: "both" });
        setG((cur) => (cur ? mergeLineage(cur, id, r) : cur));
      } catch (e) {
        setErr(e);
      } finally {
        setBusy(false);
      }
    },
    [api],
  );

  const expandAll = async () => {
    if (!g) return;
    setBusy(true);
    setErr(null);
    let cur = g;
    try {
      for (;;) {
        const next = lineageFrontier(cur);
        if (next.length === 0) break;
        if (cur.nodes.size >= LINEAGE_EXPAND_ALL_CAP) {
          setCapped(true);
          break;
        }
        const id = next[0] as string;
        cur = mergeLineage(cur, id, await api.lineage(id, { depth: 1, direction: "both" }));
        setG(cur);
      }
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };

  const name = (n: LineageNode | undefined) => n?.name ?? n?.qualified_name ?? (n ? `${n.id.slice(0, 8)}…` : "?");
  const nodes = useMemo(() => (g ? [...g.nodes.values()].sort((a, b) => (g.level.get(a.id) ?? 0) - (g.level.get(b.id) ?? 0)) : []), [g]);
  const edges = useMemo(() => (g ? [...g.edges.values()] : []), [g]);
  const types = useMemo(() => [...new Set(nodes.map((n) => String(n.asset_type ?? "asset")))].sort(), [nodes]);
  const canvasNodes: CanvasNode[] = useMemo(
    () => (g ? nodes.map((n) => ({ id: n.id, label: name(n), typeKey: String(n.asset_type ?? "asset"), hop: Math.abs(g.level.get(n.id) ?? 0), focus: n.id === g.focus })) : []),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [g, nodes],
  );
  const canvasEdges: CanvasEdge[] = useMemo(() => edges.map((e) => ({ id: e.id, source: e.source, target: e.target, label: e.transformation ?? e.level, assertion: "fact" as const })), [edges]);
  const selNode = sel?.kind === "node" ? g?.nodes.get(sel.id) : undefined;
  const selEdge = sel?.kind === "edge" ? g?.edges.get(sel.id) : undefined;
  const upstream = g ? [...g.level.values()].filter((l) => l < 0).length : 0;
  const downstream = g ? [...g.level.values()].filter((l) => l > 0).length : 0;

  return (
    <div className="ax-stack" data-testid="lineage-view" data-real="true">
      <div className="ax-graph-toolbar">
        <AssetPicker
          label="Focus asset"
          value={focus}
          testId="lineage-focus-picker"
          onPick={(id) =>
            setParams((prev) => {
              const n = new URLSearchParams(prev);
              n.set("asset", id);
              return n;
            })
          }
        />
        <div className="ax-stack">
          <p className="ax-small ax-muted">
            Opens one hop upstream and downstream. Assets you may not see are left out entirely, together with the lineage edges that touch them.
          </p>
          <div className="ax-inline ax-graph-controls">
            <Button onClick={() => void expandAll()} disabled={!g || busy} data-testid="lineage-expand-all">
              Expand all (up to {LINEAGE_EXPAND_ALL_CAP})
            </Button>
          </div>
          {capped && (
            <p className="ax-small" role="status" data-testid="lineage-capped">
              Stopped at {LINEAGE_EXPAND_ALL_CAP} assets. Expand individual assets to go further.
            </p>
          )}
        </div>
      </div>
      {!focus && <p className="ax-muted">Pick an asset to see where its data comes from and what it feeds.</p>}
      {first.isLoading && <Loading label="Loading lineage" />}
      {first.error ? <ApiProblem error={first.error} what="Lineage" /> : null}
      {err ? <ApiProblem error={err} what="Expand" /> : null}
      {g && (
        <div className="ax-graph-layout" data-testid="lineage-graph" data-busy={busy ? "true" : "false"} data-frontier={lineageFrontier(g).length}>
          <div className="ax-stack">
            <OntologyGraphCanvas
              nodes={canvasNodes}
              edges={canvasEdges}
              types={types}
              dark={resolved === "dark"}
              showEdgeLabels={edges.length <= 12}
              selected={sel?.id ?? null}
              label={`Lineage around ${name(g.nodes.get(g.focus))}: ${g.nodes.size} assets and ${g.edges.size} edges you can see. The same data is listed in the tables below.`}
              onSelectNode={(id) => setSel({ kind: "node", id })}
              onSelectEdge={(id) => setSel({ kind: "edge", id })}
            />
            <p className="ax-small ax-muted" data-testid="lineage-stats">
              {g.nodes.size} assets ({upstream} upstream, {downstream} downstream) · {g.edges.size} edges visible to you
            </p>
          </div>
          <aside className="ax-graph-side" aria-label="Selection details" data-testid="lineage-side">
            {selEdge ? (
              <Card title="Lineage edge">
                <dl className="ax-dl" data-testid="lineage-edge-details">
                  <div className="ax-dl__row">
                    <dt>From</dt>
                    <dd>{name(g.nodes.get(selEdge.source))}</dd>
                  </div>
                  <div className="ax-dl__row">
                    <dt>To</dt>
                    <dd>{name(g.nodes.get(selEdge.target))}</dd>
                  </div>
                  <div className="ax-dl__row">
                    <dt>Level</dt>
                    <dd>{selEdge.level}</dd>
                  </div>
                  <div className="ax-dl__row">
                    <dt>Transformation</dt>
                    <dd>{selEdge.transformation ?? "—"}</dd>
                  </div>
                </dl>
              </Card>
            ) : selNode ? (
              <Card title={name(selNode)} actions={selNode.certification ? <CertBadge c={selNode.certification} /> : undefined}>
                <dl className="ax-dl">
                  <div className="ax-dl__row">
                    <dt>Type</dt>
                    <dd>{typeText(String(selNode.asset_type ?? "asset"))}</dd>
                  </div>
                  <div className="ax-dl__row">
                    <dt>Qualified name</dt>
                    <dd>
                      <code>{selNode.qualified_name ?? "—"}</code>
                    </dd>
                  </div>
                  <div className="ax-dl__row">
                    <dt>Position</dt>
                    <dd>{levelText(g.level.get(selNode.id))}</dd>
                  </div>
                </dl>
                <div className="ax-inline ax-actions">
                  <Button size="sm" onClick={() => void expand(selNode.id)} disabled={busy || g.expanded.has(selNode.id)} data-testid="lineage-expand-node">
                    {g.expanded.has(selNode.id) ? "Expanded" : "+ Expand"}
                  </Button>
                  <Link className="ax-btn ax-btn--secondary ax-btn--sm" to={`/data/catalog?id=${selNode.id}`}>
                    Open in catalog
                  </Link>
                </div>
              </Card>
            ) : (
              <p className="ax-muted">Select an asset or an edge.</p>
            )}
          </aside>
        </div>
      )}
      {g && (
        <>
          <DataTable
            caption="Assets in the lineage (table view)"
            rowKey={(n: LineageNode) => n.id}
            rows={nodes}
            columns={[
              {
                key: "n",
                header: "Asset",
                render: (n) => (
                  <button type="button" className="ax-linkbtn" onClick={() => setSel({ kind: "node", id: n.id })} data-testid="lineage-node-row" data-qn={n.qualified_name}>
                    {name(n)}
                  </button>
                ),
              },
              { key: "t", header: "Type", render: (n) => typeText(String(n.asset_type ?? "asset")) },
              { key: "p", header: "Position", render: (n) => levelText(g.level.get(n.id)) },
              {
                key: "x",
                header: "Expand",
                render: (n) => (
                  <Button size="sm" variant="ghost" onClick={() => void expand(n.id)} disabled={busy || g.expanded.has(n.id)}>
                    {g.expanded.has(n.id) ? "done" : "+"}
                    <span className="ax-vh">
                      {" "}
                      {g.expanded.has(n.id) ? "expanded" : "expand"} {name(n)}
                    </span>
                  </Button>
                ),
              },
            ]}
          />
          <DataTable
            caption="Lineage edges (table view)"
            rowKey={(e: LineageEdge) => e.id}
            rows={edges}
            columns={[
              { key: "s", header: "From", render: (e) => name(g.nodes.get(e.source)) },
              {
                key: "l",
                header: "Transformation",
                render: (e) => (
                  <button type="button" className="ax-linkbtn" onClick={() => setSel({ kind: "edge", id: e.id })} data-testid="lineage-edge-row">
                    {e.transformation ?? e.level}
                  </button>
                ),
              },
              { key: "t", header: "To", render: (e) => name(g.nodes.get(e.target)) },
            ]}
          />
        </>
      )}
    </div>
  );
}
