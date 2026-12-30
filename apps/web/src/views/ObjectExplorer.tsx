import { useState } from "react";
import { title, type SourceRef, type VisibleObject } from "../api";
import { useApi } from "./useApi";

interface Props {
  selected: string | null;
  onSelect: (id: string) => void;
}

export default function ObjectExplorer({ selected, onSelect }: Props) {
  const [type, setType] = useState("");
  const [q, setQ] = useState("");
  const params = new URLSearchParams();
  if (type) params.set("type", type);
  if (q) params.set("q", q);
  const list = useApi<{ total_visible: number; items: VisibleObject[] }>(`/v1/objects?${params.toString()}`);
  const counts = useApi<{ counts_visible: Record<string, number> }>("/v1/objects/counts");
  const detail = useApi<{ object: VisibleObject; sources: SourceRef[] }>(selected ? `/v1/objects/${selected}` : null);

  return (
    <section className="grid2">
      <div>
        <h2>Object Explorer</h2>
        <p className="hint">Counts and results include only objects you are authorised to see.</p>
        <div className="chips">
          <button className={type === "" ? "active" : ""} onClick={() => setType("")}>
            all
          </button>
          {Object.entries(counts.data?.counts_visible ?? {}).map(([t, n]) => (
            <button key={t} className={type === t ? "active" : ""} onClick={() => setType(t)}>
              {t} ({n})
            </button>
          ))}
        </div>
        <input aria-label="search" placeholder="search properties" value={q} onChange={(e) => setQ(e.target.value)} />
        {list.error && <div className="error">{list.error}</div>}
        <p data-testid="total-visible">{list.data?.total_visible ?? 0} visible</p>
        <ul className="list">
          {list.data?.items.map((o) => (
            <li key={o.id} className={o.id === selected ? "active" : ""} onClick={() => onSelect(o.id)}>
              <span className="tag">{o.object_type}</span> {title(o)} {o.synthetic && <span className="syn">synthetic</span>}
            </li>
          ))}
        </ul>
      </div>
      <div>
        {detail.error && <div className="error">{detail.error}</div>}
        {detail.data && (
          <>
            <h3>{title(detail.data.object)}</h3>
            <p>
              {detail.data.object.object_type} - {detail.data.object.classification}
              {detail.data.object.markings.length > 0 && ` [${detail.data.object.markings.join(", ")}]`} - v{detail.data.object.version}
            </p>
            <table>
              <tbody>
                {Object.entries(detail.data.object.properties).map(([k, v]) => (
                  <tr key={k}>
                    <th>{k}</th>
                    <td>{JSON.stringify(v)}</td>
                  </tr>
                ))}
                {detail.data.object.redacted_fields.map((k) => (
                  <tr key={k} className="redacted">
                    <th>{k}</th>
                    <td>redacted by policy</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <h4>Source-system identities</h4>
            <ul>
              {detail.data.sources.map((s) => (
                <li key={`${s.source_system}/${s.source_object}/${s.source_id}`}>
                  {s.source_system}.{s.source_object} <span className="mono">{s.source_id}</span>
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
    </section>
  );
}
