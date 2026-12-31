import { Badge, Button } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { Link } from "react-router";
import { useLiveApi } from "@/api/live";
import type { FeedItem } from "@/api/views";
import { DraftReview } from "@/agents/DraftReview";
import { Problem } from "@/live/common";

type Decision = "approved" | "changes_requested" | "rejected";

/**
 * Agent panel beside the content (human-in-the-loop). Real mode: the agent drafts open for you on the REAL
 * M5 API (GET /api/v1/agents/drafts), each reviewable in place (diff, edit, decision); the server decides.
 * Mock mode keeps the dev-only local draft on the mock feed item.
 */
export function AgentPanel({ item, mock, onClose }: { item: FeedItem; mock: boolean; onClose: () => void }) {
  if (!mock) return <LiveAgentPanel onClose={onClose} />;
  return <MockAgentPanel item={item} onClose={onClose} />;
}

function LiveAgentPanel({ onClose }: { onClose: () => void }) {
  const live = useLiveApi();
  const q = useQuery({ queryKey: ["agents", "drafts", "open-panel"], queryFn: ({ signal }) => live.drafts(undefined, signal), retry: false });
  const open = (q.data?.items ?? []).filter((d) => d.status === "pending_approval" || d.status === "changes_requested");
  const [sel, setSel] = useState<string | null>(null);
  const shown = open.find((d) => d.id === sel) ?? open[0];
  return (
    <aside className="ax-agent" aria-label="Agent panel" data-testid="agent-panel" data-real="true">
      <header className="ax-agent__head">
        <h2 className="ax-agent__title">Agent drafts ({open.length})</h2>
        <Button variant="ghost" size="sm" onClick={onClose} aria-keyshortcuts="A">
          Close<span className="ax-visually-hidden"> agent panel</span>
        </Button>
      </header>
      {q.error ? <Problem error={q.error} what="Agent drafts" /> : null}
      {q.data && open.length === 0 && (
        <p className="ax-muted" data-testid="agent-panel-empty">
          No open agent drafts for you. Agents propose actions; you review them here and on <Link to="/automation/approvals">Approvals</Link>.
        </p>
      )}
      {open.length > 1 && (
        <ul className="ax-small" aria-label="Open drafts">
          {open.map((d) => (
            <li key={d.id}>
              <button type="button" className="ax-linkbtn" aria-pressed={d.id === shown?.id} onClick={() => setSel(d.id)}>
                {d.action_type.replace(/_/g, " ")} · {d.agent_id} · v{d.version}
              </button>
            </li>
          ))}
        </ul>
      )}
      {shown && <DraftReview draft={shown} compact />}
      {shown && (
        <p className="ax-small">
          <Link to="/automation/approvals">Open in Approvals to edit parameters</Link>
        </p>
      )}
    </aside>
  );
}

function MockAgentPanel({ item, onClose }: { item: FeedItem; onClose: () => void }) {
  const mock = true;
  const draft = item.draft;
  const textId = useId();
  const [text, setText] = useState(draft?.proposed_action ?? "");
  const [decision, setDecision] = useState<Decision | null>(null);
  useEffect(() => {
    setText(draft?.proposed_action ?? "");
    setDecision(null);
  }, [item.id, draft?.proposed_action]);

  const pending = mock ? undefined : "Decision API pending (workstreams G/I)";

  return (
    <aside className="ax-agent" aria-label="Agent panel" data-testid="agent-panel">
      <header className="ax-agent__head">
        <h2 className="ax-agent__title">Agent draft</h2>
        <Button variant="ghost" size="sm" onClick={onClose} aria-keyshortcuts="A">
          Close<span className="ax-visually-hidden"> agent panel</span>
        </Button>
      </header>
      {!draft ? (
        <p className="ax-muted">No agent draft for this item. Agents propose actions on risks and approvals; you review them here.</p>
      ) : (
        <div className="ax-agent__body">
          <p className="ax-agent__by">
            Proposed by <strong>{draft.agent}</strong>
          </p>
          <div className="ax-agent__badges">
            <Badge tone={draft.risk_class === "high" ? "danger" : draft.risk_class === "medium" ? "warning" : "info"}>risk: {draft.risk_class}</Badge>
            <Badge tone={draft.policy_result === "denied" ? "danger" : draft.policy_result === "allowed" ? "success" : "warning"}>policy: {draft.policy_result.replace("_", " ")}</Badge>
          </div>
          <label htmlFor={textId} className="ax-agent__label">
            Proposed action (you can edit before approving)
          </label>
          <textarea id={textId} className="ax-agent__text" rows={5} value={text} onChange={(e) => setText(e.target.value)} disabled={decision !== null} />
          <p className="ax-agent__why">
            <span className="ax-muted">Why: </span>
            {draft.rationale}
          </p>
          <p className="ax-agent__hitl" role="note">
            Human review required. Nothing is executed until you approve, and every decision is recorded with evidence once the approvals API is live.
          </p>
          {decision ? (
            <p className="ax-agent__done" role="status" data-testid="agent-decision">
              {decision === "approved" ? "Approved" : decision === "rejected" ? "Rejected" : "Changes requested"} by you
              {text !== draft.proposed_action ? " (with your edits)" : ""}. <strong>MOCK — nothing was executed and no backend was called.</strong>
            </p>
          ) : (
            <div className="ax-agent__actions">
              <Button variant="primary" size="sm" disabled={!!pending} title={pending} onClick={() => setDecision("approved")}>
                Approve
              </Button>
              <Button size="sm" disabled={!!pending} title={pending} onClick={() => setDecision("changes_requested")}>
                Request changes
              </Button>
              <Button variant="danger" size="sm" disabled={!!pending} title={pending} onClick={() => setDecision("rejected")}>
                Reject
              </Button>
            </div>
          )}
          {pending && <p className="ax-muted">{pending}</p>}
        </div>
      )}
    </aside>
  );
}
