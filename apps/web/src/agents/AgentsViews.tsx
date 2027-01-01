import { Badge, Button, Card, DataTable, Icon, SplitPane } from "@axiom/ui";
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useMemo, useState } from "react";
import { Link } from "react-router";
import { useLiveApi, type AgentItem, type Draft, type DraftStatus, type RunView } from "@/api/live";
import { Problem, When } from "@/live/common";
import { Loading } from "@/ontology/common";
import { statusText } from "@/live/format";
import { DraftReview, DraftStatusBadge } from "./DraftReview";

const STATUSES: DraftStatus[] = ["pending_approval", "changes_requested", "approved", "executed", "rejected", "cancelled", "failed", "compensated"];

export function useDrafts(status?: DraftStatus) {
  const live = useLiveApi();
  return useQuery({ queryKey: ["agents", "drafts", status ?? "all"], queryFn: ({ signal }) => live.drafts(status, signal), retry: false });
}

/** Kill switch control: MFA administrators only (the API decides; a refusal is shown verbatim). */
function KillSwitch({ agent }: { agent: AgentItem | null }) {
  const live = useLiveApi();
  const qc = useQueryClient();
  const id = useId();
  const [reason, setReason] = useState("");
  const engaged = agent ? agent.kill_switch_engaged : false;
  const m = useMutation({
    mutationFn: (on: boolean) => live.setKill(agent ? agent.definition.agent_id : null, on, reason.trim()),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["agents"] }),
  });
  const label = agent ? agent.definition.display_name : "all agents in this tenant";
  return (
    <div className="ax-stack ax-small" data-testid={agent ? "kill-switch" : "tenant-kill-switch"}>
      <label htmlFor={id} className="ax-label">
        Reason for {label}
      </label>
      <input id={id} className="ax-input" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} placeholder="Required by the API" />
      <div className="ax-inline">
        <Button size="sm" variant="danger" disabled={!reason.trim() || m.isPending} onClick={() => m.mutate(true)} data-testid="kill-engage">
          Stop {agent ? "agent" : "all agents"}
        </Button>
        {(engaged || !agent) && (
          <Button size="sm" disabled={!reason.trim() || m.isPending} onClick={() => m.mutate(false)} data-testid="kill-release">
            Release
          </Button>
        )}
      </div>
      {m.error ? <Problem error={m.error} what="Kill switch" /> : null}
      {m.isSuccess && <p role="status">Kill switch {m.data.engaged ? "engaged" : "released"} ({m.data.scope}).</p>}
    </div>
  );
}

/**
 * Agents on the REAL API (GET /api/v1/agents, kill switches, runs). There is no list-runs route yet, so the
 * runs shown are the ones reachable through drafts visible to you (GET /api/v1/agents/runs/{id} each).
 */
export function AgentsView() {
  const live = useLiveApi();
  const agents = useQuery({ queryKey: ["agents", "list"], queryFn: ({ signal }) => live.agents(signal), retry: false });
  const drafts = useDrafts();
  const [selected, setSelected] = useState<string | null>(null);
  const runIds = useMemo(() => [...new Set((drafts.data?.items ?? []).map((d) => d.run_id))].slice(0, 25), [drafts.data]);
  const runs = useQueries({ queries: runIds.map((id) => ({ queryKey: ["agents", "run", id], queryFn: ({ signal }: { signal: AbortSignal }) => live.run(id, signal), retry: false })) });
  const items = agents.data?.items ?? [];
  const sel = items.find((a) => a.definition.agent_id === selected) ?? null;
  const runRows = runs.map((r) => r.data).filter((r): r is RunView => !!r);
  return (
    <div className="ax-stack" data-testid="agents-view" data-real="true">
      {agents.isLoading && <Loading label="Loading agents" />}
      {agents.error ? <Problem error={agents.error} what="Agents" /> : null}
      {agents.data && (
        <DataTable
          caption={`${items.length} agents registered in your tenant`}
          rowKey={(a: AgentItem) => a.definition.agent_id}
          rows={items}
          columns={[
            {
              key: "n",
              header: "Agent",
              render: (a) => (
                <button type="button" className="ax-linkbtn" onClick={() => setSelected(a.definition.agent_id)} aria-pressed={selected === a.definition.agent_id} data-testid="agent-row">
                  {a.definition.display_name}
                </button>
              ),
            },
            { key: "v", header: "Version", render: (a) => `v${a.version}` },
            { key: "m", header: "Mode", render: (a) => statusText(a.definition.mode) },
            { key: "a", header: "May propose", render: (a) => a.definition.allowed_actions.join(", ") || "—" },
            {
              key: "k",
              header: "Kill switch",
              render: (a) => (
                <span data-testid="agent-kill-state" data-engaged={a.kill_switch_engaged ? "true" : "false"}>
                  <Badge tone={a.kill_switch_engaged ? "danger" : "success"}>{a.kill_switch_engaged ? "stopped" : "running"}</Badge>
                </span>
              ),
            },
          ]}
        />
      )}
      {sel && (
        <Card title={`${sel.definition.display_name} (${sel.definition.agent_id})`}>
          <dl className="ax-dl ax-small">
            <dt>Objective</dt>
            <dd>{sel.definition.objective}</dd>
            <dt>Purpose</dt>
            <dd>
              <code>{sel.definition.purpose}</code>
            </dd>
            <dt>Tools</dt>
            <dd>{sel.definition.allowed_tools.join(", ")}</dd>
            <dt>Classification ceiling</dt>
            <dd>{sel.definition.max_classification}</dd>
            <dt>Markings ceiling</dt>
            <dd>{sel.definition.markings_ceiling.join(", ") || "none"}</dd>
          </dl>
          <KillSwitch agent={sel} />
        </Card>
      )}
      <Card title="Tenant-wide kill switch">
        <KillSwitch agent={null} />
      </Card>
      <Card title="Runs" actions={<Badge tone="info">from drafts visible to you</Badge>}>
        {drafts.error ? <Problem error={drafts.error} what="Drafts" /> : null}
        <DataTable
          caption={`${runRows.length} runs`}
          rowKey={(r: RunView) => r.run.id}
          rows={runRows}
          columns={[
            { key: "i", header: "Run", render: (r) => <code data-testid="run-row">{r.run.id.slice(0, 8)}</code> },
            { key: "a", header: "Agent", render: (r) => `${r.run.agent_id} v${r.run.agent_version}` },
            { key: "t", header: "Task", render: (r) => r.run.task },
            { key: "s", header: "Status", render: (r) => statusText(r.run.status) },
            { key: "n", header: "Steps", render: (r) => r.steps.length },
            { key: "d", header: "Drafts", render: (r) => r.drafts.length },
            { key: "c", header: "Started", render: (r) => <When iso={r.run.created_at} /> },
          ]}
        />
        <p className="ax-muted ax-small">A list-runs API is not available yet; runs without a draft you can see are not listed here.</p>
      </Card>
    </div>
  );
}

/** Approvals: agent drafts you requested or may review, with the review pane beside the list. */
export function ApprovalsView() {
  const [status, setStatus] = useState<DraftStatus | "">("pending_approval");
  const statusId = useId();
  const drafts = useDrafts(status || undefined);
  const [selected, setSelected] = useState<string | null>(null);
  const live = useLiveApi();
  const items = drafts.data?.items ?? [];
  const current = items.find((d) => d.id === selected) ?? items[0];
  const detail = useQuery({
    queryKey: ["agents", "draft", current?.id],
    queryFn: ({ signal }) => live.draft(current?.id ?? "", signal),
    enabled: !!current,
    retry: false,
  });
  const shown = detail.data ?? current;
  return (
    <div className="ax-stack" data-testid="approvals-view" data-real="true">
      <div className="ax-inline">
        <label htmlFor={statusId} className="ax-label">
          Status
        </label>
        <select id={statusId} className="ax-input" value={status} onChange={(e) => (setStatus(e.target.value as DraftStatus | ""), setSelected(null))} data-testid="draft-filter">
          <option value="">All</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {statusText(s)}
            </option>
          ))}
        </select>
        <span className="ax-muted ax-small">You see drafts you requested and drafts you may review. Others are not listed.</span>
      </div>
      {drafts.isLoading && <Loading label="Loading drafts" />}
      {drafts.error ? <Problem error={drafts.error} what="Drafts" /> : null}
      {drafts.data && (
        <SplitPane
          label="Resize drafts list"
          storageKey="axiom.split.approvals"
          mobileView={selected ? "secondary" : "primary"}
          primary={
            items.length === 0 ? (
              <p className="ax-muted" role="status" data-testid="drafts-empty">
                No drafts {status ? `with status “${statusText(status)}” ` : ""}visible to you.
              </p>
            ) : (
              <ul className="ax-feed" aria-label="Agent drafts" data-testid="draft-list">
                {items.map((d: Draft) => (
                  <li key={d.id} className={d.id === shown?.id ? "ax-row is-selected" : "ax-row"}>
                    <button type="button" className="ax-row__main" aria-current={d.id === shown?.id ? "true" : undefined} onClick={() => setSelected(d.id)} data-testid="draft-row">
                      <span className="ax-row__body">
                        <span className="ax-row__top">
                          <span className="ax-row__title ax-row__title--sentence">{d.action_type.replace(/_/g, " ")}</span>
                          <span className="ax-muted ax-small">v{d.version}</span>
                        </span>
                        <span className="ax-row__meta">
                          <DraftStatusBadge s={d.status} />
                          <span className="ax-row__source">{d.agent_id}</span>
                          <span>{statusText(d.viewer_role)}</span>
                        </span>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )
          }
          secondary={
            shown ? (
              <div className="ax-pane">
                <Button variant="ghost" size="sm" className="ax-detail__back" onClick={() => setSelected(null)}>
                  <Icon name="back" /> Back to drafts
                </Button>
                <DraftReview draft={shown} />
              </div>
            ) : (
              <p className="ax-muted">Select a draft.</p>
            )
          }
        />
      )}
      {detail.error ? <Problem error={detail.error} what="Draft" /> : null}
      <p className="ax-small">
        <Link to="/agents">Agents, kill switches and runs</Link>
      </p>
    </div>
  );
}
