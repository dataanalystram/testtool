import { createContext, useContext, useMemo, type ReactNode } from "react";
import { useAuth } from "@/auth/AuthContext";
import { config } from "@/config";
import { createApiClient } from "./client";
import { axiomApi, type AxiomApi } from "./endpoints";

const ApiContext = createContext<AxiomApi | null>(null);

export function ApiProvider({ children, api }: { children: ReactNode; api?: AxiomApi }) {
  const { getAccessToken } = useAuth();
  const value = useMemo(() => api ?? axiomApi(createApiClient({ baseUrl: config.apiBase, getAccessToken })), [api, getAccessToken]);
  return <ApiContext.Provider value={value}>{children}</ApiContext.Provider>;
}

export function useApi(): AxiomApi {
  const v = useContext(ApiContext);
  if (!v) throw new Error("useApi must be used inside ApiProvider");
  return v;
}
