import { createContext, useContext, useMemo, type ReactNode } from "react";
import { useAuth } from "@/auth/AuthContext";
import { config } from "@/config";
import { createApiClient } from "./client";
import { axiomApi, type AxiomApi } from "./endpoints";
import { CatalogApiContext, catalogApi, type CatalogApi } from "./catalog";
import { OntologyApiContext, ontologyApi, type OntologyApi } from "./ontology";

const ApiContext = createContext<AxiomApi | null>(null);

export function ApiProvider({ children, api, ontology, catalog }: { children: ReactNode; api?: AxiomApi; ontology?: OntologyApi; catalog?: CatalogApi }) {
  const { getAccessToken } = useAuth();
  const client = useMemo(() => createApiClient({ baseUrl: config.apiBase, getAccessToken }), [getAccessToken]);
  const value = useMemo(() => api ?? axiomApi(client), [api, client]);
  const onto = useMemo(() => ontology ?? ontologyApi(client), [ontology, client]);
  const cat = useMemo(() => catalog ?? catalogApi(client), [catalog, client]);
  return (
    <ApiContext.Provider value={value}>
      <OntologyApiContext.Provider value={onto}>
        <CatalogApiContext.Provider value={cat}>{children}</CatalogApiContext.Provider>
      </OntologyApiContext.Provider>
    </ApiContext.Provider>
  );
}

export function useApi(): AxiomApi {
  const v = useContext(ApiContext);
  if (!v) throw new Error("useApi must be used inside ApiProvider");
  return v;
}
