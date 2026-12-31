import { Badge, Card, Spinner } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { useApi } from "@/api/ApiContext";
import { ApiError } from "@/api/client";
import { useAuth } from "@/auth/AuthContext";

/**
 * REAL integration: calls axiom-api `GET /v1/me` with the in-memory Keycloak access token and shows the
 * principal exactly as the API validated it (tenant derived from the token server-side), with the
 * response's correlation id. Not called in dev-only mock mode.
 */
export function ApiSessionCard() {
  const { mock, claims } = useAuth();
  const api = useApi();
  const q = useQuery({ queryKey: ["me"], queryFn: ({ signal }) => api.me(signal), enabled: !mock, retry: false });

  if (mock) {
    return (
      <Card title="Verified by Axiom API" actions={<Badge tone="warning">Not called in mock mode</Badge>}>
        <p className="ax-muted">Mock sessions have no token, so the real API is not called.</p>
      </Card>
    );
  }
  if (q.isLoading) {
    return (
      <Card title="Verified by Axiom API">
        <Spinner label="Asking the Axiom API who you are" />
      </Card>
    );
  }
  if (q.error || !q.data) {
    const e = q.error instanceof ApiError ? q.error : null;
    return (
      <Card title="Verified by Axiom API" actions={<Badge tone="danger">Not verified</Badge>}>
        <p className="ax-error" data-testid="api-session-error">
          The API did not confirm this session{e ? ` (HTTP ${e.status}${e.code ? `, ${e.code}` : ""})` : ""}.
          {e?.requestId ? (
            <>
              {" "}
              Correlation id <code>{e.requestId}</code>.
            </>
          ) : null}
        </p>
      </Card>
    );
  }
  const me = q.data.data;
  const match = !!claims?.tenant && claims.tenant === me.tenant_id;
  return (
    <Card title="Verified by Axiom API" actions={<Badge tone="success">GET /v1/me · 200</Badge>}>
      <dl className="ax-dl" data-testid="api-session">
        <dt>Subject</dt>
        <dd>
          <code data-testid="api-subject">{me.subject}</code>
        </dd>
        <dt>Tenant (server-derived)</dt>
        <dd>
          <code data-testid="api-tenant">{me.tenant_id}</code>
          <Badge tone={match ? "success" : "danger"}>
            <span data-testid="api-tenant-match">{match ? "matches token" : "differs from token"}</span>
          </Badge>
        </dd>
        <dt>Principal kind</dt>
        <dd>{me.kind}</dd>
        <dt>Roles</dt>
        <dd>{me.roles.length ? me.roles.map((r) => <Badge key={r}>{r}</Badge>) : "none"}</dd>
        <dt>MFA</dt>
        <dd>{me.mfa ? "yes" : "no"}</dd>
        <dt>Correlation id</dt>
        <dd>
          <code data-testid="api-request-id">{q.data.requestId}</code>
        </dd>
      </dl>
    </Card>
  );
}
