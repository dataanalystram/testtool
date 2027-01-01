import { Badge, Card } from "@axiom/ui";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { useOntologyApi } from "@/api/ontology";
import { formatValue, objectTitle, typeLabel } from "./access";
import { ApiProblem, Loading, typeIndex, useOntology } from "./common";
import { When } from "@/live/common";

/** Preview of one visible object: properties (redactions named, values never shown), sources with evidence, events. */
export function ObjectPreview({ id }: { id: string }) {
  const api = useOntologyApi();
  const onto = useOntology();
  const types = typeIndex(onto.data?.definition);
  const q = useQuery({ queryKey: ["ontology", "object", id], queryFn: ({ signal }) => api.object(id, signal), retry: false });
  const ev = useQuery({ queryKey: ["ontology", "events", id], queryFn: ({ signal }) => api.events(id, signal), retry: false, enabled: q.isSuccess });
  if (q.isLoading) return <Loading label="Loading the object" />;
  if (q.error || !q.data) return <ApiProblem error={q.error} what="Object" />;
  const o = q.data.object;
  const t = types.get(o.object_type);
  const title = objectTitle(o, t?.title_property);
  return (
    <div className="ax-stack" data-testid="object-preview" data-object-id={o.id}>
      <Card
        title={title}
        actions={
          <span className="ax-inline">
            <Badge tone="info">{typeLabel(t, o.object_type)}</Badge>
            {o.synthetic && <Badge tone="warning">Synthetic</Badge>}
          </span>
        }
      >
        <div className="ax-inline ax-actions">
          <Link className="ax-btn ax-btn--secondary ax-btn--sm" to={`/ontology/graph?focus=${o.id}`} data-testid="open-graph">
            Explore in graph
          </Link>
          <Link className="ax-btn ax-btn--secondary ax-btn--sm" to={`/ontology/path?from=${o.id}`}>
            Find a path from here
          </Link>
        </div>
        <dl className="ax-dl" data-testid="object-properties">
          {Object.entries(o.properties).map(([k, v]) => (
            <div key={k} className="ax-dl__row">
              <dt>{k}</dt>
              <dd>{formatValue(v)}</dd>
            </div>
          ))}
          {o.redacted_fields.map((k) => (
            <div key={k} className="ax-dl__row">
              <dt>{k}</dt>
              <dd>
                <Badge tone="warning">Redacted for you</Badge>
              </dd>
            </div>
          ))}
          <div className="ax-dl__row">
            <dt>Classification</dt>
            <dd>{o.classification}</dd>
          </div>
          <div className="ax-dl__row">
            <dt>Markings</dt>
            <dd>{o.markings.length ? o.markings.join(", ") : "none"}</dd>
          </div>
          <div className="ax-dl__row">
            <dt>Valid from</dt>
            <dd>{new Date(o.valid_from).toISOString().slice(0, 10)}</dd>
          </div>
        </dl>
      </Card>
      <Card title="Sources and evidence">
        {q.data.sources.length === 0 ? (
          <p className="ax-muted">No source records visible to you.</p>
        ) : (
          <ul className="ax-list" data-testid="object-sources">
            {q.data.sources.map((s) => (
              <li key={`${s.source_system}/${s.source_object}/${s.source_id}`}>
                <code>{s.source_system}</code> {s.source_object} <code>{s.source_id}</code>{" "}
                {s.evidence ? (
                  <Link to={`/ontology/evidence/${s.evidence.id}`} data-testid="evidence-link">
                    View evidence
                  </Link>
                ) : (
                  <span className="ax-muted">no evidence visible</span>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card title="Events">
        {ev.isLoading && <Loading label="Loading events" />}
        {ev.error ? <ApiProblem error={ev.error} what="Events" /> : null}
        {ev.data && ev.data.events.length === 0 && <p className="ax-muted">No events.</p>}
        {ev.data && ev.data.events.length > 0 && (
          <ul className="ax-list">
            {ev.data.events.map((e) => (
              <li key={e.id}>
                <strong>{e.event_type}</strong> <When iso={e.occurred_at} />
                {e.redacted_fields.length ? <span className="ax-muted"> {e.redacted_fields.length} field(s) withheld</span> : null}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
