import { Button, Menu, type MenuItem } from "@axiom/ui";
import { useAuth } from "@/auth/AuthContext";

/**
 * Bound to token claims only. The current tenant is the token's `axiom_tenant`; the browser cannot pick a
 * tenant the token does not carry. Moving to another tenant means signing in again with an identity bound
 * to it (the API re-derives tenant from the new token).
 */
export function TenantSwitcher() {
  const { claims, signOut, mock } = useAuth();
  const tenant = claims?.tenant ?? null;
  const others = (claims?.tenants ?? []).filter((t) => t !== tenant);
  const items: MenuItem[] = [
    ...others.map((t) => ({
      id: `t-${t}`,
      label: `${t} — sign in again to switch`,
      onSelect: () => void signOut(),
      disabled: mock,
    })),
    { id: "reauth", label: "Sign in to another tenant…", onSelect: () => void signOut(), disabled: mock },
  ];
  return (
    <Menu
      label="Tenant"
      header={
        <>
          Tenant from your identity token. It cannot be changed in the browser.
        </>
      }
      items={items}
      trigger={
        <Button variant="ghost" size="sm" aria-label={`Tenant: ${tenant ?? "none in token"}. Open tenant menu`} data-testid="tenant-switcher">
          <span className="ax-tenant__label">Tenant</span>
          <span className="ax-tenant__value">{tenant ?? "none in token"}</span>
        </Button>
      }
    />
  );
}
