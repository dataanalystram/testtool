import { NavLink } from "react-router";
import { useCommands } from "@/commands/CommandContext";

/** Phone-only bottom action bar (hidden by CSS above 900px): thumb-reachable primary destinations and search. */
export function BottomBar() {
  const { setPaletteOpen } = useCommands();
  return (
    <nav aria-label="Quick actions" className="ax-bottombar" data-testid="bottom-bar">
      <NavLink to="/" end className={({ isActive }) => (isActive ? "ax-bottombar__btn is-active" : "ax-bottombar__btn")}>
        <span aria-hidden="true">⌂</span>
        <span>Home</span>
      </NavLink>
      <button type="button" className="ax-bottombar__btn" onClick={() => setPaletteOpen(true)}>
        <span aria-hidden="true">⌕</span>
        <span>Search</span>
      </button>
      <NavLink to="/automation/approvals" className={({ isActive }) => (isActive ? "ax-bottombar__btn is-active" : "ax-bottombar__btn")}>
        <span aria-hidden="true">✓</span>
        <span>Approvals</span>
      </NavLink>
      <NavLink to="/platform/admin" className={({ isActive }) => (isActive ? "ax-bottombar__btn is-active" : "ax-bottombar__btn")}>
        <span aria-hidden="true">◉</span>
        <span>Session</span>
      </NavLink>
    </nav>
  );
}
