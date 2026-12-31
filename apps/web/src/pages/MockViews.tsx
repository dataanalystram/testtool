import { Badge, Card, DataTable, Spinner, type BadgeTone } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { useApi } from "@/api/ApiContext";
import type { ApprovalRequestView as ApprovalRequest, CatalogAssetView as CatalogAsset, ConnectorSummaryView as ConnectorSummary, GraphEdgeView as GraphEdge, ObjectTypeDef } from "@/api/contracts";
import { GraphView } from "@/graph/GraphView";
import type { MockView } from "@/modules/registry";
import { OntologyCanvas } from "@/ontology/OntologyCanvas";
import { useTheme } from "@/theme/theme";

/**
 * Views that call the PLANNED API paths. In this release they are reachable only with dev-only MSW mocks
 * on (the shell shows the MOCK DATA banner); otherwise ModulePage renders BackendPending instead.
 */
export function MockModuleView({ view }: { view: MockView }) {
  switch (view) {
    case "connectors":
      return <ConnectorsView />;
    case "approvals":
      return <ApprovalsView />;
    case "catalog":
      return <CatalogView />;
    case "graph":
      return <GraphModuleView />;
    case "ontology":
      return <OntologyView />;
  }
}

function QueryState({ isLoading, error }: { isLoading: boolean; error: unknown }) {
  if (isLoading) return <Spinner />;
  if (error)
    return (
      <p role="alert" className="ax-error">
        Request failed: {error instanceof Error ? error.message : String(error)}
      </p>
    );
  return null;
}

const statusTone: Record<ConnectorSummary["status"], BadgeTone> = { healthy: "success", degraded: "warning", failing: "danger", disabled: "neutral" };

function ConnectorsView() {
  const api = useApi();
  const q = useQuery({ queryKey: ["connectors"], queryFn: ({ signal }) => api.listConnectors(signal) });
  if (!q.data) return <QueryState isLoading={q.isLoading} error={q.error} />;
  return (
    <DataTable<ConnectorSummary>
      caption="Connectors"
      rows={q.data.items}
      rowKey={(r) => r.id}
      columns={[
        { key: "name", header: "Name", render: (r) => r.name },
        { key: "kind", header: "Kind", render: (r) => r.kind },
        { key: "status", header: "Status", render: (r) => <Badge tone={statusTone[r.status]}>{r.status}</Badge> },
        { key: "sync", header: "Last sync", render: (r) => r.last_sync_at ?? "never" },
      ]}
    />
  );
}

function ApprovalsView() {
  const api = useApi();
  const q = useQuery({ queryKey: ["approvals"], queryFn: ({ signal }) => api.listApprovals(signal) });
  if (!q.data) return <QueryState isLoading={q.isLoading} error={q.error} />;
  return (
    <DataTable<ApprovalRequest>
      caption="Approval requests"
      rows={q.data.items}
      rowKey={(r) => r.id}
      columns={[
        { key: "action", header: "Proposed action", render: (r) => r.action },
        { key: "by", header: "Proposed by", render: (r) => r.proposed_by },
        { key: "risk", header: "Risk", render: (r) => <Badge tone={r.risk_class === "high" ? "danger" : r.risk_class === "medium" ? "warning" : "info"}>{r.risk_class}</Badge> },
        { key: "policy", header: "Policy result", render: (r) => r.policy_result },
        { key: "state", header: "State", render: (r) => r.state },
      ]}
    />
  );
}

function CatalogView() {
  const api = useApi();
  const q = useQuery({ queryKey: ["catalog"], queryFn: ({ signal }) => api.listCatalogAssets(signal) });
  if (!q.data) return <QueryState isLoading={q.isLoading} error={q.error} />;
  return (
    <DataTable<CatalogAsset>
      caption="Catalog assets"
      rows={q.data.items}
      rowKey={(r) => r.id}
      columns={[
        { key: "name", header: "Asset", render: (r) => r.name },
        { key: "source", header: "Source", render: (r) => r.source },
        { key: "kind", header: "Kind", render: (r) => r.kind },
        { key: "cert", header: "Certified", render: (r) => (r.certified ? <Badge tone="success">certified</Badge> : <Badge>uncertified</Badge>) },
        { key: "owner", header: "Owner", render: (r) => r.owner ?? "unassigned" },
      ]}
    />
  );
}

function GraphModuleView() {
  const api = useApi();
  const { resolved } = useTheme();
  const q = useQuery({ queryKey: ["graph", "customer-1"], queryFn: ({ signal }) => api.getNeighbourhood("customer-1", signal) });
  if (!q.data) return <QueryState isLoading={q.isLoading} error={q.error} />;
  const label = (id: string) => q.data.nodes.find((n) => n.id === id)?.label ?? id;
  return (
    <div className="ax-stack">
      <Card title="Relationships">
        <GraphView data={q.data} dark={resolved === "dark"} label={`Relationship graph with ${q.data.nodes.length} entities and ${q.data.edges.length} relationships; the same data is listed in the table below.`} />
      </Card>
      <DataTable<GraphEdge>
        caption="Relationships (table view of the graph)"
        rows={q.data.edges}
        rowKey={(r) => r.id}
        columns={[
          { key: "from", header: "From", render: (r) => label(r.source) },
          { key: "rel", header: "Relationship", render: (r) => r.label },
          { key: "to", header: "To", render: (r) => label(r.target) },
          { key: "prov", header: "Provenance", render: (r) => (r.provenance === "inferred" ? <Badge tone="warning">inferred</Badge> : <Badge>source</Badge>) },
        ]}
      />
    </div>
  );
}

function OntologyView() {
  const api = useApi();
  const { resolved } = useTheme();
  const q = useQuery({ queryKey: ["ontology-schema"], queryFn: ({ signal }) => api.getOntologySchema(signal) });
  if (!q.data) return <QueryState isLoading={q.isLoading} error={q.error} />;
  return (
    <div className="ax-stack">
      <Card title="Object types and links">
        <OntologyCanvas schema={q.data} dark={resolved === "dark"} />
      </Card>
      <DataTable<ObjectTypeDef>
        caption="Object types (table view)"
        rows={q.data.object_types}
        rowKey={(r) => r.api_name}
        columns={[
          { key: "name", header: "Object type", render: (r) => r.display_name },
          { key: "api", header: "API name", render: (r) => <code>{r.api_name}</code> },
          { key: "class", header: "Classification", render: (r) => r.classification ?? "internal" },
          { key: "props", header: "Properties", render: (r) => r.properties.length },
          { key: "pk", header: "Primary key", render: (r) => <code>{r.primary_key}</code> },
        ]}
      />
    </div>
  );
}
