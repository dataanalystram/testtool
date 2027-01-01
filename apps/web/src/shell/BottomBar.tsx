import { Icon } from "@axiom/ui";
import { NavLink } from "react-router";
import { useCommands } from "@/commands/CommandContext";

/** Phone-only bottom action bar (hidden by CSS above 900px): thumb-reachable primary destinations and search. */
export function BottomBar() {
  const { setPaletteOpen } = useCommands();
  return (
    <nav aria-label="Quick actions" className="ax-bottombar" data-testid="bottom-bar">
      <NavLink to="/" end className={({ isActive }) => (isActive ? "ax-bottombar__btn is-active" : "ax-bottombar__btn")}>
        <Icon name="home" size={18} />
        <span>Home</span>
      </NavLink>
      <button type="button" className="ax-bottombar__btn" onClick={() => setPaletteOpen(true)}>
        <Icon name="search" size={18} />
        <span>Search</span>
      </button>
      <NavLink to="/automation/approvals" className={({ isActive }) => (isActive ? "ax-bottombar__btn is-active" : "ax-bottombar__btn")}>
        <Icon name="approve" size={18} />
        <span>Approvals</span>
      </NavLink>
      <NavLink to="/platform/admin" className={({ isActive }) => (isActive ? "ax-bottombar__btn is-active" : "ax-bottombar__btn")}>
        <Icon name="person" size={18} />
        <span>Session</span>
      </NavLink>
    </nav>
  );
}
