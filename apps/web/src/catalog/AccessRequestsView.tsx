import { Badge, Button, DataTable, PageHeader, type BadgeTone } from "@axiom/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";
import { Link } from "react-router";
import { useCatalogApi, type AccessRequest, type RequestStatus } from "@/api/catalog";
import { ApiProblem, Loading, useAccess } from "@/ontology/common";
import { When } from "@/live/common";

const TONE: Record<RequestStatus, BadgeTone> = { pending: "info", approved: "success", denied: "danger", cancelled: "neutral" };

/** Reviewer controls are offered to access administrators; the API decides (Approve + ExpandAccess, MFA). */
export function canReviewAccess(roles: readonly string[]): boolean {
  return roles.includes("axiom-access-admin") || roles.includes("axiom-admin");
}

/**
 * Access requests on the REAL API (GET /v1/catalog/access-requests, POST .../cancel, POST .../decision).
 * Requesters see only their own requests; approvers see requests on assets they can see. Requests on
 * assets the caller may not see are never listed.
 */
export function AccessRequestsView() {
  const api = useCatalogApi();
  const qc = useQueryClient();
  const access = useAccess();
  const reviewer = canReviewAccess(access.roles);
  const [status, setStatus] = useState<RequestStatus | "">("");
  const statusId = useId();
  const r = useQuery({ queryKey: ["catalog", "requests", status], queryFn: ({ signal }) => api.requests(status || undefined, signal) });
  const done = () => void qc.invalidateQueries({ queryKey: ["catalog", "requests"] });
  const cancel = useMutation({ mutationFn: (id: string) => api.cancel(id), onSuccess: done });
  const decide = useMutation({ mutationFn: (v: { id: string; d: "approve" | "deny" }) => api.decide(v.id, v.d), onSuccess: done });
  const rows = r.data?.requests ?? [];
  return (
    <div className="ax-stack" data-testid="access-requests-view" data-real="true">
      <PageHeader title="Access requests" description="Requests for access to catalog data. You see your own requests; reviewers see requests on assets they can see." />
      <div className="ax-inline">
        <label htmlFor={statusId} className="ax-label">
          Status
        </label>
        <select id={statusId} className="ax-input" value={status} onChange={(e) => setStatus(e.target.value as RequestStatus | "")}>
          <option value="">All</option>
          <option value="pending">Pending</option>
          <option value="approved">Approved</option>
          <option value="denied">Denied</option>
          <option value="cancelled">Cancelled</option>
        </select>
        <Link to="/data/catalog">Find an asset to request</Link>
      </div>
      {r.isLoading && <Loading label="Loading requests" />}
      {r.error ? <ApiProblem error={r.error} what="Access requests" /> : null}
      {cancel.error ? <ApiProblem error={cancel.error} what="Cancel" /> : null}
      {decide.error ? <ApiProblem error={decide.error} what="Decision" /> : null}
      {r.data && (
        <DataTable
          caption={`${rows.length} access requests visible to you`}
          rowKey={(q: AccessRequest) => q.id}
          rows={rows}
          columns={[
            {
              key: "a",
              header: "Asset",
              render: (q) => (
                <Link to={`/data/catalog?id=${q.asset_id}`} data-testid="request-asset">
                  {q.asset_id.slice(0, 8)}…
                </Link>
              ),
            },
            { key: "r", header: "Reason", render: (q) => <span data-testid="request-reason-cell">{q.reason}</span> },
            {
              key: "s",
              header: "Status",
              render: (q) => (
                <span data-testid="request-status" data-status={q.status}>
                  <Badge tone={TONE[q.status] ?? "neutral"}>{q.status}</Badge>
                </span>
              ),
            },
            { key: "w", header: "Requested", render: (q) => <When iso={q.created_at} /> },
            {
              key: "x",
              header: "Actions",
              render: (q) =>
                q.status !== "pending" ? (
                  (q.decision_note ?? "—")
                ) : (
                  <span className="ax-inline">
                    <Button size="sm" variant="ghost" onClick={() => cancel.mutate(q.id)} disabled={cancel.isPending} data-testid="request-cancel">
                      Cancel<span className="ax-vh"> request {q.reason}</span>
                    </Button>
                    {reviewer && (
                      <>
                        <Button size="sm" onClick={() => decide.mutate({ id: q.id, d: "approve" })} disabled={decide.isPending}>
                          Approve
                        </Button>
                        <Button size="sm" variant="danger" onClick={() => decide.mutate({ id: q.id, d: "deny" })} disabled={decide.isPending}>
                          Deny
                        </Button>
                      </>
                    )}
                  </span>
                ),
            },
          ]}
        />
      )}
    </div>
  );
}
