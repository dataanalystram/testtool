import { Link, useLocation } from "react-router";
import { moduleByPath } from "@/modules/registry";

export function Breadcrumbs() {
  const { pathname } = useLocation();
  const mod = moduleByPath(pathname);
  const crumbs: Array<{ label: string; to?: string }> = [{ label: "Axiom", to: "/" }];
  if (mod && mod.path !== "/") crumbs.push({ label: mod.group }, { label: mod.title });
  else if (mod) crumbs.push({ label: mod.title });
  else crumbs.push({ label: "Not found" });
  return (
    <nav aria-label="Breadcrumb" className="ax-breadcrumbs">
      <ol>
        {crumbs.map((c, i) => {
          const last = i === crumbs.length - 1;
          return (
            <li key={`${c.label}-${i}`}>
              {last ? (
                <span aria-current="page">{c.label}</span>
              ) : c.to ? (
                <Link to={c.to}>{c.label}</Link>
              ) : (
                <span>{c.label}</span>
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
