import { useEffect, useState } from "react";
import { api, ApiError, hasToken, setToken } from "./api";
import { completeLogin, login } from "./auth";
import OntologyStudio from "./views/OntologyStudio";
import ObjectExplorer from "./views/ObjectExplorer";
import RelationshipExplorer from "./views/RelationshipExplorer";
import KnowledgeGraph from "./views/KnowledgeGraph";
import EvidenceViewer from "./views/EvidenceViewer";

type Tab = "studio" | "objects" | "relationships" | "graph" | "evidence";
const TABS: [Tab, string][] = [
  ["studio", "Ontology Studio"],
  ["objects", "Object Explorer"],
  ["relationships", "Relationship Explorer"],
  ["graph", "Knowledge Graph"],
  ["evidence", "Source Evidence & Exposure"],
];

interface Me {
  subject: string;
  tenant_id: string;
  roles: string[];
  mfa: boolean;
}

export default function App() {
  const [tab, setTab] = useState<Tab>("studio");
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [pasted, setPasted] = useState("");

  useEffect(() => {
    completeLogin()
      .then((t) => {
        if (t) {
          setToken(t);
          return api<Me>("/v1/me").then(setMe);
        }
      })
      .catch((e: unknown) => setError(String(e)));
  }, []);

  const usePasted = () => {
    setToken(pasted.trim());
    api<Me>("/v1/me")
      .then((m) => {
        setMe(m);
        setError(null);
      })
      .catch((e: unknown) => setError(e instanceof ApiError ? `${e.code}: ${e.message} (correlation ${e.correlationId})` : String(e)));
  };

  return (
    <div className="app">
      <div className="synthetic-banner" role="status">
        SYNTHETIC DEMONSTRATION DATA - not customer information. Every object shown comes from the live Axiom API and is flagged synthetic.
      </div>
      <header>
        <h1>Wigmore Axiom</h1>
        {me ? (
          <span className="who" data-testid="who">
            {me.subject.slice(0, 8)}... tenant {me.tenant_id.slice(0, 8)}... roles {me.roles.filter((r) => r.startsWith("axiom-")).join(", ") || "none"} {me.mfa ? "MFA" : "no MFA"}
          </span>
        ) : (
          <span className="login">
            <button onClick={() => void login()}>Sign in with Keycloak</button>
            <input aria-label="Bearer token (development)" placeholder="or paste a development bearer token" value={pasted} onChange={(e) => setPasted(e.target.value)} />
            <button onClick={usePasted} disabled={!pasted}>
              Use token
            </button>
          </span>
        )}
      </header>
      {error && <div className="error">{error}</div>}
      <nav>
        {TABS.map(([k, label]) => (
          <button key={k} className={tab === k ? "active" : ""} onClick={() => setTab(k)}>
            {label}
          </button>
        ))}
      </nav>
      <main>
        {!hasToken() ? (
          <p>Sign in to load the ontology. Nothing is shown without an authenticated, authorised session.</p>
        ) : (
          <>
            {tab === "studio" && <OntologyStudio />}
            {tab === "objects" && <ObjectExplorer selected={selected} onSelect={setSelected} />}
            {tab === "relationships" && <RelationshipExplorer selected={selected} onSelect={setSelected} />}
            {tab === "graph" && <KnowledgeGraph selected={selected} onSelect={setSelected} />}
            {tab === "evidence" && <EvidenceViewer selected={selected} onSelect={setSelected} />}
          </>
        )}
      </main>
    </div>
  );
}
