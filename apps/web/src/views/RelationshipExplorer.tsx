import { title, type LinkRecord, type VisibleObject } from "../api";
import { useApi } from "./useApi";

interface Props {
  selected: string | null;
  onSelect: (id: string) => void;
}

export default function RelationshipExplorer({ selected, onSelect }: Props) {
  const g = useApi<{ nodes: VisibleObject[]; edges: LinkRecord[] }>(selected ? `/v1/objects/${selected}/graph?depth=1` : null);
  if (!selected) return <p>Select an object in the Object Explorer first.</p>;
  const name = (id: string) => {
    const n = g.data?.nodes.find((x) => x.id === id);
    return n ? title(n) : id.slice(0, 8);
  };
  return (
    <section>
      <h2>Relationship Explorer</h2>
      <p className="hint">Only relationships whose both ends you may see are listed. Assertion levels: fact (source system), inferred (rule), predicted (model).</p>
      {g.error && <div className="error">{g.error}</div>}
      <table>
        <thead>
          <tr>
            <th>Source</th>
            <th>Link</th>
            <th>Target</th>
            <th>Assertion</th>
            <th>Confidence</th>
          </tr>
        </thead>
        <tbody>
          {g.data?.edges.map((e) => (
            <tr key={e.id}>
              <td className="link" onClick={() => onSelect(e.source)}>
                {name(e.source)}
              </td>
              <td>{e.link_type}</td>
              <td className="link" onClick={() => onSelect(e.target)}>
                {name(e.target)}
              </td>
              <td>
                <span className={`assert ${e.assertion}`}>{e.assertion}</span>
              </td>
              <td>{e.confidence ?? ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
