import { createContext, useContext, useMemo, type ReactNode } from "react";
import { useAuth } from "@/auth/AuthContext";
import { config } from "@/config";
import { createApiClient } from "./client";
import { axiomApi, type AxiomApi } from "./endpoints";
import { CatalogApiContext, catalogApi, type CatalogApi } from "./catalog";
import { LiveApiContext, liveApi, type LiveApi } from "./live";
import { OntologyApiContext, ontologyApi, type OntologyApi } from "./ontology";

const ApiContext = createContext<AxiomApi | null>(null);

export function ApiProvider({ children, api, ontology, catalog, live }: { children: ReactNode; api?: AxiomApi; ontology?: OntologyApi; catalog?: CatalogApi; live?: LiveApi }) {
  const { getAccessToken } = useAuth();
  const client = useMemo(() => createApiClient({ baseUrl: config.apiBase, getAccessToken }), [getAccessToken]);
  const value = useMemo(() => api ?? axiomApi(client), [api, client]);
  const onto = useMemo(() => ontology ?? ontologyApi(client), [ontology, client]);
  const cat = useMemo(() => catalog ?? catalogApi(client), [catalog, client]);
  const lv = useMemo(() => live ?? liveApi(client), [live, client]);
  return (
    <ApiContext.Provider value={value}>
      <OntologyApiContext.Provider value={onto}>
        <CatalogApiContext.Provider value={cat}>
          <LiveApiContext.Provider value={lv}>{children}</LiveApiContext.Provider>
        </CatalogApiContext.Provider>
      </OntologyApiContext.Provider>
    </ApiContext.Provider>
  );
}

export function useApi(): AxiomApi {
  const v = useContext(ApiContext);
  if (!v) throw new Error("useApi must be used inside ApiProvider");
  return v;
}
