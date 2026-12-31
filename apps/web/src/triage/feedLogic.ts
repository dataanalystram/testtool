import type { FeedItem, LinkKind, LinkRef } from "@/api/views";

export type FeedTab = "signal" | "noise";

/** Open items for a tab, optionally filtered by one unified tag. Order is preserved (newest first from the API). */
export function visibleItems(items: FeedItem[], tab: FeedTab, tag: string | null): FeedItem[] {
  return items.filter((i) => i.status === "open" && i.signal === (tab === "signal") && (!tag || i.tags.includes(tag)));
}

export function counts(items: FeedItem[]): Record<FeedTab, number> {
  const open = items.filter((i) => i.status === "open");
  return { signal: open.filter((i) => i.signal).length, noise: open.filter((i) => !i.signal).length };
}

/** j/k movement, clamped (no wrap, like a mail client). */
export function moveIndex(current: number, delta: number, length: number): number {
  if (length === 0) return -1;
  if (current < 0) return delta > 0 ? 0 : length - 1;
  return Math.max(0, Math.min(length - 1, current + delta));
}

/** After removing the item at `index`, the selection moves to the next item (or the new last one). */
export function nextAfterRemoval(list: FeedItem[], index: number): string | null {
  const rest = list.filter((_, i) => i !== index);
  if (rest.length === 0) return null;
  return (rest[Math.min(index, rest.length - 1)] as FeedItem).id;
}

const ROUTES: Record<LinkKind, string> = {
  entity: "/ontology/entities",
  document: "/data/catalog",
  evidence: "/trust/evidence",
  outcome: "/outcomes",
};

export function linkRoute(l: Pick<LinkRef, "kind" | "id">): string {
  return `${ROUTES[l.kind]}?ref=${encodeURIComponent(l.id)}`;
}

/** The "@query" being typed immediately before the caret, if any. */
export function mentionQuery(text: string, caret: number): { start: number; query: string } | null {
  const before = text.slice(0, caret);
  const m = /(^|\s)@([^\s@]{0,40})$/.exec(before);
  if (!m) return null;
  return { start: caret - (m[2]?.length ?? 0) - 1, query: m[2] ?? "" };
}

export function filterLinkables(all: LinkRef[], query: string, limit = 6): LinkRef[] {
  const q = query.toLowerCase();
  return all.filter((l) => l.label.toLowerCase().includes(q) || l.kind.includes(q)).slice(0, limit);
}

/** Splits note text into plain segments and @-mentions of the given links (longest label first). */
export function splitMentions(text: string, links: LinkRef[]): Array<string | LinkRef> {
  const sorted = [...links].sort((a, b) => b.label.length - a.label.length);
  const out: Array<string | LinkRef> = [];
  let rest = text;
  while (rest.length > 0) {
    let best: { at: number; link: LinkRef } | null = null;
    for (const l of sorted) {
      const at = rest.indexOf(`@${l.label}`);
      if (at >= 0 && (!best || at < best.at)) best = { at, link: l };
    }
    if (!best) {
      out.push(rest);
      break;
    }
    if (best.at > 0) out.push(rest.slice(0, best.at));
    out.push(best.link);
    rest = rest.slice(best.at + best.link.label.length + 1);
  }
  return out;
}
