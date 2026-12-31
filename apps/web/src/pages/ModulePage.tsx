import { BackendPending, PageHeader } from "@axiom/ui";
import { useAuth } from "@/auth/AuthContext";
import type { ModuleDef } from "@/modules/registry";
import { CatalogView } from "@/catalog/CatalogView";
import { GlossaryView } from "@/catalog/GlossaryView";
import { LineageView } from "@/catalog/LineageView";
import { ExplorerView } from "@/ontology/ExplorerView";
import { ExposureView } from "@/ontology/ExposureView";
import { GraphExplorer } from "@/ontology/GraphExplorer";
import { StudioView } from "@/ontology/StudioView";
import { MockModuleView } from "./MockViews";
import { ApiSessionCard } from "./ApiSessionCard";
import { SessionCard } from "./SessionCard";

export function ModulePage({ module: m }: { module: ModuleDef }) {
  const { mock } = useAuth();
  const showMock = mock && m.mockView !== undefined;
  return (
    <div className="ax-stack" data-module={m.id}>
      <PageHeader title={m.title} description={m.summary} />
      {m.id === "administration" && (
        <div className="ax-grid2">
          <SessionCard />
          <ApiSessionCard />
        </div>
      )}
      {showMock && m.mockView ? (
        <MockModuleView view={m.mockView} />
      ) : !mock && m.realView ? (
        <RealModuleView view={m.realView} />
      ) : (
        <BackendPending module={m.title} workstream={m.workstream} contract={m.contract ? `${m.contract} (planned)` : undefined}>
          {m.plannedUx && (
            <>
              <h3 className="ax-pending__sub">Planned interaction design (not built yet)</h3>
              <ul className="ax-hints" data-testid="planned-ux">
                {m.plannedUx.map((u) => (
                  <li key={u}>{u}</li>
                ))}
              </ul>
            </>
          )}
        </BackendPending>
      )}
    </div>
  );
}

function RealModuleView({ view }: { view: NonNullable<ModuleDef["realView"]> }) {
  switch (view) {
    case "studio":
      return <StudioView />;
    case "explorer":
      return <ExplorerView />;
    case "graph":
      return <GraphExplorer />;
    case "exposure":
      return <ExposureView />;
    case "catalog":
      return <CatalogView />;
    case "glossary":
      return <GlossaryView />;
    case "lineage":
      return <LineageView />;
  }
}
