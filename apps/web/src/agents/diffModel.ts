/**
 * Reviewer-facing rows from a draft's dry-run diff (`{"action_type", "edits": [Edit]}`, Edit tagged by `op`,
 * crates/agents/src/executor.rs). Built only from what the API returned; unknown ops are shown raw.
 */
export interface DiffRow {
  op: string;
  target: string;
  property: string;
  before: string;
  after: string;
}

function show(v: unknown): string {
  if (v === undefined) return "—";
  if (v === null) return "(absent)";
  return typeof v === "string" ? v : JSON.stringify(v);
}

function ref(v: unknown): string {
  if (v && typeof v === "object" && "kind" in v) {
    const r = v as { kind: string; value?: unknown };
    return r.kind === "created" ? `new:${show(r.value)}` : show(r.value);
  }
  return show(v);
}

export function diffRows(diff: unknown): DiffRow[] {
  const edits = diff && typeof diff === "object" && Array.isArray((diff as { edits?: unknown }).edits) ? ((diff as { edits: unknown[] }).edits as Array<Record<string, unknown>>) : [];
  const rows: DiffRow[] = [];
  for (const e of edits) {
    const op = typeof e.op === "string" ? e.op : "unknown";
    if (op === "modify") {
      const before = (e.before ?? {}) as Record<string, unknown>;
      const after = (e.after ?? {}) as Record<string, unknown>;
      const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
      const target = `${show(e.object_type)} ${show(e.object)}`;
      for (const k of keys) rows.push({ op, target, property: k, before: show(before[k]), after: show(after[k]) });
      if (keys.length === 0) rows.push({ op, target, property: "—", before: "—", after: "—" });
    } else if (op === "create") {
      const props = (e.properties ?? {}) as Record<string, unknown>;
      const target = `${show(e.object_type)} (new ${show(e.alias)})`;
      for (const [k, v] of Object.entries(props)) rows.push({ op, target, property: k, before: "—", after: show(v) });
    } else if (op === "delete") {
      rows.push({ op, target: `${show(e.object_type)} ${show(e.object)}`, property: "—", before: "exists", after: "retired" });
    } else if (op === "create_link" || op === "delete_link") {
      rows.push({ op, target: show(e.link_type), property: `${ref(e.source)} → ${ref(e.target)}`, before: op === "create_link" ? "—" : "linked", after: op === "create_link" ? "linked" : "—" });
    } else if (op === "notify") {
      rows.push({ op, target: `template ${show(e.template)}`, property: "recipients", before: "—", after: show(e.recipients) });
    } else {
      rows.push({ op, target: "—", property: "—", before: "—", after: show(e) });
    }
  }
  return rows;
}

/** Parse the reviewer's edited parameters; only a JSON object is accepted. */
export function parseParams(text: string): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
  try {
    const v: unknown = JSON.parse(text);
    if (!v || typeof v !== "object" || Array.isArray(v)) return { ok: false, error: "Parameters must be a JSON object." };
    return { ok: true, value: v as Record<string, unknown> };
  } catch (e) {
    return { ok: false, error: `Not valid JSON: ${(e as Error).message}` };
  }
}

export const OPEN_STATUSES = ["pending_approval", "changes_requested"] as const;
export function isOpen(status: string): boolean {
  return (OPEN_STATUSES as readonly string[]).includes(status);
}
