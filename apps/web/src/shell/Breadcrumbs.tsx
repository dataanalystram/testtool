import { Link, useLocation } from "react-router";
import { moduleByPath } from "@/modules/registry";
import { sentenceCase } from "./SideNav";

export function Breadcrumbs() {
  const { pathname } = useLocation();
  const mod = moduleByPath(pathname);
  const crumbs: Array<{ label: string; to?: string }> = [{ label: "Axiom", to: "/" }];
  if (pathname === "/") crumbs.push({ label: "Home" });
  else if (mod) crumbs.push({ label: sentenceCase(mod.group) }, { label: mod.title });
  else if (pathname === "/ontology/path") crumbs.push({ label: "Ontology & graph" }, { label: "Knowledge graph", to: "/ontology/graph" }, { label: "Path finder" });
  else if (pathname.startsWith("/ontology/evidence/")) crumbs.push({ label: "Ontology & graph" }, { label: "Entity explorer", to: "/ontology/entities" }, { label: "Source evidence" });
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
