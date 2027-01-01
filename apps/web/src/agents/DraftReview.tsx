import { Badge, Button, DataTable, type BadgeTone } from "@axiom/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState, useSyncExternalStore } from "react";
import { useApi } from "@/api/ApiContext";
import { useLiveApi, type Decision, type Draft } from "@/api/live";
import { IdsInText, IdText, Markings, Problem, When } from "@/live/common";
import { compactJson, statusText } from "@/live/format";
import { diffRows, isOpen, parseParams, type DiffRow } from "./diffModel";

const STATUS_TONE: Record<string, BadgeTone> = {
  pending_approval: "warning",
  changes_requested: "info",
  approved: "success",
  executed: "success",
  rejected: "danger",
  failed: "danger",
  cancelled: "neutral",
  compensated: "neutral",
};
const RISK_TONE: Record<string, BadgeTone> = { high: "danger", medium: "warning", low: "info" };

export function DraftStatusBadge({ s }: { s: string }) {
  return (
    <span data-testid="draft-status" data-status={s}>
      <Badge tone={STATUS_TONE[s] ?? "neutral"}>{statusText(s)}</Badge>
    </span>
  );
}

/** The caller's MFA state as axiom-api validated it (GET /v1/me). */
export function useMfa(): boolean | null {
  const api = useApi();
  const q = useQuery({ queryKey: ["me"], queryFn: ({ signal }) => api.me(signal), retry: false, staleTime: 60_000 });
  return q.data ? q.data.data.mfa : null;
}

/** Phone-width viewport (same breakpoint as the app's phone layout). jsdom / old browsers without matchMedia: false. */
const NARROW = "(max-width: 900px)";
function useNarrow(): boolean {
  return useSyncExternalStore(
    (cb) => {
      if (typeof window.matchMedia !== "function") return () => {};
      const mq = window.matchMedia(NARROW);
      mq.addEventListener("change", cb);
      return () => mq.removeEventListener("change", cb);
    },
    () => typeof window.matchMedia === "function" && window.matchMedia(NARROW).matches,
    () => false,
  );
}

/**
 * Review one agent draft on the REAL API: dry-run diff, requester edit (with the draft `version`), reviewer
 * decision (approve / request changes / reject, with `version` and an optional comment) and requester
 * cancel. The server decides every step; refusals (MFA, separation of duties, stale version) are shown
 * verbatim from its problem+json. Nothing executes here: an approved draft runs later under a single-use
 * permit in the agent worker.
 */
export function DraftReview({ draft, compact = false }: { draft: Draft; compact?: boolean }) {
  const live = useLiveApi();
  const qc = useQueryClient();
  const mfa = useMfa();
  const ids = useId();
  const narrow = useNarrow();
  const [params, setParams] = useState(() => compactJson(draft.parameters));
  const [comment, setComment] = useState("");
  const [parseError, setParseError] = useState<string | null>(null);
  useEffect(() => {
    setParams(compactJson(draft.parameters));
    setParseError(null);
  }, [draft.id, draft.version, draft.parameters]);

  const refresh = (d?: Draft) => {
    if (d) qc.setQueryData(["agents", "draft", d.id], d);
    void qc.invalidateQueries({ queryKey: ["agents"] });
  };
  const edit = useMutation({ mutationFn: (p: Record<string, unknown>) => live.editDraft(draft.id, draft.version, p), onSuccess: refresh });
  const decide = useMutation({ mutationFn: (d: Decision) => live.decide(draft.id, d, draft.version, comment.trim() || undefined), onSuccess: refresh });
  const cancel = useMutation({ mutationFn: () => live.cancelDraft(draft.id), onSuccess: refresh });

  const open = isOpen(draft.status);
  const requester = draft.viewer_role === "requester";
  const rows = diffRows(draft.diff);
  const cards = compact || narrow;
  const saveEdit = () => {
    const p = parseParams(params);
    if (!p.ok) return setParseError(p.error);
    setParseError(null);
    edit.mutate(p.value);
  };

  return (
    <article className="ax-draft" aria-labelledby={`${ids}-t`} data-testid="draft-review" data-draft={draft.id} data-version={draft.version}>
      <header className="ax-draft__head">
        <h3 id={`${ids}-t`} className="ax-draft__title">
          {draft.action_type.replace(/_/g, " ")}
        </h3>
        <div className="ax-inline">
          <DraftStatusBadge s={draft.status} />
          <Badge tone={RISK_TONE[draft.risk_class] ?? "neutral"}>{draft.risk_class} risk</Badge>
          <span className="ax-marking" title="Data classification">{draft.classification}</span>
          <span data-testid="draft-version" className="ax-muted">v{draft.version}</span>
        </div>
        <div className="ax-inline ax-muted ax-small">
          <span>Proposed by {draft.agent_id}</span>
          <span>You are the {draft.viewer_role}</span>
        </div>
      </header>
      <dl className="ax-dl ax-small">
        <dt>Markings</dt>
        <dd>
          <Markings m={draft.markings} />
        </dd>
        <dt>Run</dt>
        <dd>
          <IdText id={draft.run_id} />
        </dd>
        {draft.decided_by && (
          <>
            <dt>Decided</dt>
            <dd>
              <When iso={draft.decided_at} />
              {draft.decision_comment ? <q>{draft.decision_comment}</q> : null}
            </dd>
          </>
        )}
      </dl>
      <p className="ax-draft__why">
        <span className="ax-muted">Agent rationale, unverified model output: </span>
        {draft.rationale}
      </p>

      <h4 className="ax-detail__h">Dry-run diff</h4>
      <div data-testid="draft-diff" className="ax-diff">
        {cards ? (
          // Agent panel or phone width: one card per change, so Before/After never clip or need sideways scrolling.
          <ul className="ax-diffcards" aria-label={`Proposed changes (${rows.length})`}>
            {rows.length === 0 && <li className="ax-muted">No changes.</li>}
            {rows.map((r) => (
              <li key={`${r.op}-${r.target}-${r.property}`} className="ax-diffcard">
                <dl className="ax-diffcard__dl">
                  <dt>Change</dt>
                  <dd>{r.op.replace(/_/g, " ")}</dd>
                  <dt>Target</dt>
                  <dd>
                    <IdsInText text={r.target} />
                  </dd>
                  <dt>Property</dt>
                  <dd>{r.property}</dd>
                  <dt>Before</dt>
                  <dd>
                    <span data-testid="diff-before">{r.before}</span>
                  </dd>
                  <dt>After</dt>
                  <dd>
                    <span data-testid="diff-after">
                      <IdsInText text={r.after} />
                    </span>
                  </dd>
                </dl>
              </li>
            ))}
          </ul>
        ) : (
          <DataTable
            caption={`Proposed changes (${rows.length})`}
            rowKey={(r: DiffRow) => `${r.op}-${r.target}-${r.property}`}
            rows={rows}
            columns={[
              { key: "o", header: "Change", render: (r) => r.op.replace(/_/g, " ") },
              { key: "t", header: "Target", render: (r) => <IdsInText text={r.target} /> },
              { key: "p", header: "Property", render: (r) => r.property },
              { key: "b", header: "Before", render: (r) => <span data-testid="diff-before">{r.before}</span> },
              { key: "a", header: "After", render: (r) => (
                <span data-testid="diff-after">
                  <IdsInText text={r.after} />
                </span>
              ) },
            ]}
          />
        )}
      </div>

      {requester && open && !compact && (
        <section className="ax-detail__section" aria-labelledby={`${ids}-e`}>
          <h4 id={`${ids}-e`} className="ax-detail__h">
            Edit parameters (requester)
          </h4>
          <label htmlFor={`${ids}-p`} className="ax-label">
            Parameters (JSON). Saving re-runs the dry run and bumps the version; any earlier review is reset.
          </label>
          <textarea id={`${ids}-p`} className="ax-agent__text ax-mono" rows={6} value={params} onChange={(e) => setParams(e.target.value)} data-testid="draft-params" />
          {parseError && (
            <p className="ax-error" role="alert">
              {parseError}
            </p>
          )}
          <div className="ax-inline">
            <Button size="sm" onClick={saveEdit} disabled={edit.isPending} data-testid="draft-save">
              Save edit (v{draft.version} → v{draft.version + 1})
            </Button>
            <Button size="sm" variant="ghost" onClick={() => cancel.mutate()} disabled={cancel.isPending} data-testid="draft-cancel">
              Withdraw draft
            </Button>
          </div>
          {edit.error ? <Problem error={edit.error} what="Edit" /> : null}
          {cancel.error ? <Problem error={cancel.error} what="Withdraw" /> : null}
        </section>
      )}

      {open && (
        <section className="ax-detail__section" aria-labelledby={`${ids}-d`}>
          <h4 id={`${ids}-d`} className="ax-detail__h">
            Decision
          </h4>
          <p className="ax-agent__hitl" role="note" data-testid="approval-rule">
            Approval needs a <strong>second human</strong>, not the person who asked the agent, signed in <strong>with MFA</strong>. The server enforces both
            and records the decision; nothing runs until an approved draft is executed under a single-use permit.
            {requester ? " This is your own draft, so the server will refuse your decision." : ""}
            {mfa === false ? " Your current session has no MFA." : ""}
          </p>
          <label htmlFor={`${ids}-c`} className="ax-label">
            Comment (optional)
          </label>
          <input id={`${ids}-c`} className="ax-input" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={2000} data-testid="draft-comment" />
          <div className="ax-agent__actions">
            <Button variant="primary" size="sm" onClick={() => decide.mutate("approve")} disabled={decide.isPending} data-testid="draft-approve">
              Approve
            </Button>
            <Button size="sm" onClick={() => decide.mutate("request_changes")} disabled={decide.isPending} data-testid="draft-request-changes">
              Request changes
            </Button>
            <Button variant="danger" size="sm" onClick={() => decide.mutate("reject")} disabled={decide.isPending} data-testid="draft-reject">
              Reject
            </Button>
          </div>
          {decide.error ? <Problem error={decide.error} what="Decision" /> : null}
          {decide.isSuccess && (
            <p role="status" data-testid="draft-decided">
              Recorded: {statusText(decide.data.status)}.
            </p>
          )}
        </section>
      )}
    </article>
  );
}
