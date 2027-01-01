import { humanize } from "./access";

/** Label sizing for the knowledge graph canvas (pure, unit-tested). */

/** Smallest on-screen size (CSS px) a node label may be drawn at, whatever the zoom. */
export const MIN_SCREEN_LABEL_PX = 11;
/** Node label size in graph units at zoom 1. */
export const BASE_NODE_LABEL_PX = 13;
/** Longest label drawn on the canvas; the full name is in the tooltip, the details panel and the table. */
export const MAX_LABEL_CHARS = 22;

/** Truncate to `max` characters (by code point) with an ellipsis. */
export function shortLabel(text: string, max = MAX_LABEL_CHARS): string {
  const chars = Array.from(text.trim());
  if (chars.length <= max) return chars.join("");
  return `${chars.slice(0, Math.max(1, max - 1)).join("").trimEnd()}…`;
}

/**
 * Font size in graph units so that the label is at least `minScreen` CSS px on screen at `zoom`
 * (never smaller than `base`, never larger than `cap` so a far zoom-out stays bounded).
 */
export function labelFontFor(zoom: number, base = BASE_NODE_LABEL_PX, minScreen = MIN_SCREEN_LABEL_PX, cap = 32): number {
  if (!Number.isFinite(zoom) || zoom <= 0) return base;
  return Math.min(cap, Math.max(base, minScreen / zoom));
}

export type EdgeLabelMode = "all" | "selected" | "off";

/**
 * Default link-label mode: label every link only while the graph is small enough that labels cannot collide
 * around the focus; past that, label only the selected object's links, drawn near their far end.
 */
export function defaultEdgeLabelMode(edgeCount: number): EdgeLabelMode {
  return edgeCount <= 6 ? "all" : "selected";
}

/** Human labels for link provenance keys written by the ontology engine (unknown keys are humanised). */
const PROVENANCE_LABELS: Record<string, string> = {
  method: "Method",
  recorded_at: "Recorded",
  rule: "Rule",
  source: "Source",
  source_system: "Source system",
  model: "Model",
  model_version: "Model version",
  run_id: "Run",
};

export function provenanceLabel(key: string): string {
  return PROVENANCE_LABELS[key] ?? humanize(key);
}
