import { useState } from "react";
import { api, type Definition } from "../api";
import { errorText, useApi } from "./useApi";

interface Current {
  version: number | null;
  definition: Definition | null;
}
interface Versions {
  versions: { version: number; status: string; definition_sha256: string; created_by: string }[];
}

export default function OntologyStudio() {
  const cur = useApi<Current>("/v1/ontology");
  const vers = useApi<Versions>("/v1/ontology/versions");
  const [draft, setDraft] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [impact, setImpact] = useState<unknown>(null);

  const seed = () =>
    api("/v1/demo/synthetic-dataset", { method: "POST" })
      .then((r) => {
        setMsg(`Synthetic dataset: ${JSON.stringify(r)}`);
        cur.reload();
        vers.reload();
      })
      .catch((e: unknown) => setMsg(errorText(e)));
  const saveDraft = () =>
    api<{ version: number }>("/v1/ontology/drafts", { method: "POST", body: draft })
      .then((r) => api(`/v1/ontology/versions/${r.version}/impact`).then((i) => (setImpact(i), setMsg(`Draft v${r.version} saved; review its impact, then publish.`))))
      .then(() => vers.reload())
      .catch((e: unknown) => setMsg(errorText(e)));
  const publish = (v: number) =>
    api(`/v1/ontology/versions/${v}/publish`, { method: "POST" })
      .then((r) => {
        setImpact(r);
        cur.reload();
        vers.reload();
      })
      .catch((e: unknown) => setMsg(errorText(e)));

  const d = cur.data?.definition;
  return (
    <section>
      <h2>Ontology Studio</h2>
      {cur.error && <div className="error">{cur.error}</div>}
      {msg && <div className="note">{msg}</div>}
      <p>
        Published version: <strong data-testid="published-version">{cur.data?.version ?? "none"}</strong>{" "}
        <button onClick={seed}>Load synthetic multi-system dataset</button>
      </p>
      {d && (
        <div className="grid2">
          <div>
            <h3>Object types ({d.object_types.length})</h3>
            <table>
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Properties</th>
                  <th>Classification / markings</th>
                  <th>Source mappings</th>
                </tr>
              </thead>
              <tbody>
                {d.object_types.map((t) => (
                  <tr key={t.api_name}>
                    <td>{t.api_name}</td>
                    <td>
                      {[...t.shared_properties, ...t.properties.map((p) => `${p.api_name}${p.required ? "*" : ""}:${p.data_type.kind}${p.classification ? `(${p.classification})` : ""}`)].join(", ")}
                    </td>
                    <td>
                      {t.classification}
                      {t.markings.length > 0 && ` [${t.markings.join(", ")}]`}
                    </td>
                    <td>{t.source_mappings.map((m) => `${m.system}.${m.object}`).join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div>
            <h3>Link types</h3>
            <table>
              <tbody>
                {d.link_types.map((l) => (
                  <tr key={l.api_name}>
                    <td>{l.api_name}</td>
                    <td>
                      {l.source} &rarr; {l.target}
                    </td>
                    <td>{l.cardinality}</td>
                    <td>{l.allowed_assertions.join("/")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <h3>Interfaces, actions, functions</h3>
            <ul>
              {d.interfaces.map((i) => (
                <li key={i.api_name}>interface {i.api_name}: {i.properties.join(", ")}</li>
              ))}
              {d.action_types.map((a) => (
                <li key={a.api_name}>
                  action {a.api_name} on {a.target} {a.requires_approval ? "(approval required)" : ""}
                </li>
              ))}
              {d.functions.map((f) => (
                <li key={f.api_name}>
                  function {f.api_name} reads {f.reads.join(", ")} {f.deterministic ? "(deterministic)" : ""}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
      <h3>Versions</h3>
      <table>
        <tbody>
          {vers.data?.versions.map((v) => (
            <tr key={v.version}>
              <td>v{v.version}</td>
              <td>{v.status}</td>
              <td className="mono">{v.definition_sha256.slice(0, 16)}</td>
              <td>{v.created_by.slice(0, 8)}</td>
              <td>{v.status === "draft" && <button onClick={() => void publish(v.version)}>Publish</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <h3>New draft (JSON definition)</h3>
      <textarea rows={8} value={draft} onChange={(e) => setDraft(e.target.value)} placeholder='{"object_types": [...], "link_types": [...]}' />
      <div>
        <button onClick={() => setDraft(JSON.stringify(d ?? {}, null, 2))}>Start from published</button> <button onClick={() => void saveDraft()} disabled={!draft}>Validate and save draft</button>
      </div>
      {impact !== null && <pre className="mono">{JSON.stringify(impact, null, 2)}</pre>}
    </section>
  );
}
