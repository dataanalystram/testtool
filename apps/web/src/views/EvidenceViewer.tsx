import { useState } from "react";
import { api, type EvidenceRecord, type SourceRef, type VisibleObject } from "../api";
import { errorText, useApi } from "./useApi";

interface Props {
  selected: string | null;
  onSelect: (id: string) => void;
}

interface Finding {
  label: "fact" | "inferred" | "predicted";
  rule: string;
  statement: string;
  object_ids: string[];
  confidence: number | null;
}
interface Exposure {
  as_of: string;
  synthetic_data: boolean;
  exposed_customers: {
    customer_id: string;
    customer: string;
    overdue_by_currency: Record<string, number>;
    contract_value_at_risk_by_currency: Record<string, number>;
    affected_contracts: string[];
    contributing_projects: string[];
    evidence_ids: string[];
    findings: Finding[];
  }[];
  predictions: Finding[];
  not_visible_types: string[];
  redacted_properties: Record<string, string[]>;
}

const money = (m: Record<string, number>) =>
  Object.entries(m)
    .map(([c, v]) => `${(v / 100).toLocaleString(undefined, { minimumFractionDigits: 2 })} ${c}`)
    .join(" + ") || "-";

export default function EvidenceViewer({ selected, onSelect }: Props) {
  const exp = useApi<Exposure>("/v1/usecases/customer-exposure");
  const detail = useApi<{ object: VisibleObject; sources: SourceRef[] }>(selected ? `/v1/objects/${selected}` : null);
  const [ev, setEv] = useState<EvidenceRecord | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const openEvidence = (id: string) =>
    api<EvidenceRecord>(`/v1/evidence/${id}`)
      .then((e) => (setEv(e), setErr(null)))
      .catch((e: unknown) => setErr(errorText(e)));

  return (
    <section className="grid2">
      <div>
        <h2>Customer financial exposure</h2>
        <p className="hint">Deterministic rules R1-R3 over the objects you may see. Labels: fact / inferred / predicted. Amounts are per currency (no conversion).</p>
        {exp.error && <div className="error">{exp.error}</div>}
        {exp.data && exp.data.not_visible_types.length > 0 && (
          <div className="note">Not visible to you: {exp.data.not_visible_types.join(", ")} (missing marking). Results exclude them.</div>
        )}
        {exp.data?.exposed_customers.map((c) => (
          <div key={c.customer_id} className="card" data-testid="exposed-customer">
            <h3 className="link" onClick={() => onSelect(c.customer_id)}>
              {c.customer}
            </h3>
            <p>
              Overdue (fact): {money(c.overdue_by_currency)} - Contract value at risk (inferred): {money(c.contract_value_at_risk_by_currency)}
            </p>
            <p>
              Affected contracts: {c.affected_contracts.length}, contributing projects: {c.contributing_projects.length}
            </p>
            <ul>
              {c.findings.map((f, i) => (
                <li key={i}>
                  <span className={`assert ${f.label}`}>{f.label}</span> {f.rule}: {f.statement}
                </li>
              ))}
            </ul>
            <p>
              Evidence:{" "}
              {c.evidence_ids.map((id) => (
                <button key={id} className="small" onClick={() => void openEvidence(id)}>
                  {id.slice(0, 8)}
                </button>
              ))}
            </p>
          </div>
        ))}
        {exp.data && exp.data.predictions.length > 0 && (
          <>
            <h3>Predictions (never counted as exposure)</h3>
            <ul>
              {exp.data.predictions.map((p, i) => (
                <li key={i}>
                  <span className="assert predicted">{p.label}</span> {p.statement} (confidence {p.confidence})
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
      <div>
        <h2>Source Evidence Viewer</h2>
        {err && <div className="error">{err}</div>}
        {ev && (
          <div className="card">
            <p>
              {ev.source_system}.{ev.source_object} <span className="mono">{ev.source_id}</span> {ev.synthetic && <span className="syn">synthetic</span>}
            </p>
            <p className="mono">sha256 {ev.content_sha256}</p>
            <pre className="mono">{JSON.stringify(ev.excerpt, null, 2)}</pre>
          </div>
        )}
        {detail.data && (
          <>
            <h3>Sources of the selected object</h3>
            <ul>
              {detail.data.sources.map((s) => (
                <li key={`${s.source_system}/${s.source_id}`}>
                  {s.source_system}.{s.source_object} {s.source_id}{" "}
                  {s.evidence && (
                    <button className="small" onClick={() => setEv(s.evidence)}>
                      view evidence
                    </button>
                  )}
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
    </section>
  );
}
