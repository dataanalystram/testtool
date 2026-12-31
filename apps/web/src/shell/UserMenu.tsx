import { Button, Menu } from "@axiom/ui";
import { useNavigate } from "react-router";
import { useAuth } from "@/auth/AuthContext";

export function UserMenu() {
  const { claims, signOut, mock } = useAuth();
  const navigate = useNavigate();
  const name = claims?.username ?? claims?.subject ?? "Signed in";
  return (
    <Menu
      label="Account"
      header={<>Signed in as {name}</>}
      items={[
        { id: "session", label: "Your session", onSelect: () => void navigate("/platform/admin") },
        { id: "signout", label: mock ? "Sign out (disabled in mock mode)" : "Sign out", onSelect: () => void signOut(), disabled: mock },
      ]}
      trigger={
        <Button variant="ghost" size="sm" data-testid="user-menu">
          <span aria-hidden="true" className="ax-avatar">
            {name.slice(0, 1).toUpperCase()}
          </span>
          <span className="ax-visually-hidden">Account: </span>
          <span className="ax-user__name">{name}</span>
        </Button>
      }
    />
  );
}
