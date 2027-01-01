import { NavLink } from "react-router";
import { modulesByGroup } from "@/modules/registry";

/** "Ontology & Graph" -> "Ontology & graph": groups are typed ids; display is sentence case. */
export function sentenceCase(s: string): string {
  return s.replace(/(\s)(\p{Lu})(\p{Ll})/gu, (_m, sp: string, a: string, b: string) => `${sp}${a.toLowerCase()}${b}`);
}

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
          <h2 className="ax-sidenav__heading">{sentenceCase(group)}</h2>
          <ul>
            {modules.map((m) => (
              <li key={m.id}>
                <NavLink to={m.path} end className={(s) => `${linkClass(s)}${m.realView ? "" : " is-pending"}`} onClick={onNavigate}>
                  {m.title}
                  {!m.realView && <span className="ax-visually-hidden">, not available yet</span>}
                </NavLink>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </nav>
  );
}
