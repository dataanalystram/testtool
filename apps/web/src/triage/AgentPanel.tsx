import { Badge, Button } from "@axiom/ui";
import { useEffect, useId, useState } from "react";
import type { FeedItem } from "@/api/views";

type Decision = "approved" | "changes_requested" | "rejected";

/**
 * Agent panel beside the content (human-in-the-loop): the agent's draft is shown and editable; nothing
 * runs until a human decides. In this build decisions are local to the dev-only mock session — the
 * decision API (POST /api/v1/approvals/{id}/decision, workstreams G/I) does not exist yet.
 */
export function AgentPanel({ item, mock, onClose }: { item: FeedItem; mock: boolean; onClose: () => void }) {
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
