import { Badge, Card } from "@axiom/ui";
import { useAuth } from "@/auth/AuthContext";

/** Real data: the signed-in identity as carried by the Keycloak token (display only; the API enforces authorization). */
export function SessionCard() {
  const { claims, mock } = useAuth();
  if (!claims) return null;
  const exp = claims.expiresAt ? new Date(claims.expiresAt * 1000).toLocaleString() : "—";
  return (
    <Card title="Your session" actions={mock ? <Badge tone="warning">Synthetic mock session</Badge> : <Badge tone="success">From identity token</Badge>}>
      <dl className="ax-dl" data-testid="session-card">
        <dt>User</dt>
        <dd>{claims.username ?? "—"}</dd>
        <dt>Subject</dt>
        <dd>
          <code>{claims.subject}</code>
        </dd>
        <dt>Tenant</dt>
        <dd data-testid="session-tenant">{claims.tenant ? <code>{claims.tenant}</code> : "No tenant claim in token"}</dd>
        <dt>Roles</dt>
        <dd>{claims.roles.length ? claims.roles.map((r) => <Badge key={r}>{r}</Badge>) : "No Axiom realm roles"}</dd>
        <dt>Access token expires</dt>
        <dd>{exp}</dd>
        <dt>Issuer</dt>
        <dd>{claims.issuer ?? "—"}</dd>
      </dl>
    </Card>
  );
}
