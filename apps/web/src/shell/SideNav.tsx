import { NavLink } from "react-router";
import { modulesByGroup } from "@/modules/registry";

const linkClass = ({ isActive }: { isActive: boolean }) => (isActive ? "ax-sidenav__link is-active" : "ax-sidenav__link");

export function SideNav({ id, onNavigate }: { id: string; onNavigate?: () => void }) {
  return (
    <nav id={id} aria-label="Modules" className="ax-sidenav">
      <ul className="ax-sidenav__top">
        <li>
          <NavLink to="/" end className={linkClass} onClick={onNavigate}>
            Home
          </NavLink>
        </li>
      </ul>
      {modulesByGroup().map(({ group, modules }) => (
        <div key={group} className="ax-sidenav__group">
          <h2 className="ax-sidenav__heading">{group}</h2>
          <ul>
            {modules.map((m) => (
              <li key={m.id}>
                <NavLink to={m.path} end className={linkClass} onClick={onNavigate}>
                  {m.title}
                </NavLink>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </nav>
  );
}
