import { Badge, TagList, type ContextMenuItem } from "@axiom/ui";
import { useEffect, useRef, type KeyboardEvent, type MouseEvent } from "react";
import type { FeedItem, FeedKind } from "@/api/views";

export const KIND_LABEL: Record<FeedKind, string> = { risk: "Risk", approval: "Approval", task: "Task", agent_draft: "Agent draft" };
const KIND_TONE: Record<FeedKind, "danger" | "warning" | "info" | "success"> = { risk: "danger", approval: "warning", task: "info", agent_draft: "success" };

export interface FeedListProps {
  items: FeedItem[];
  selectedId: string | null;
  label: string;
  onSelect: (id: string, open: boolean) => void;
  menuFor: (item: FeedItem) => ContextMenuItem[];
  openMenu: (x: number, y: number, item: FeedItem) => void;
  onDone: (item: FeedItem) => void;
  onRemind: (item: FeedItem) => void;
  tagFilter: string | null;
  onTag: (tag: string) => void;
}

/**
 * Dense triage list. Each row has one primary button (select/open) plus hover/focus row actions; right-click,
 * Shift+F10 or the context-menu key open the row menu. j/k move the selection (registered by HomePage).
 */
export function FeedList({ items, selectedId, label, onSelect, openMenu, onDone, onRemind, tagFilter, onTag }: FeedListProps) {
  const refs = useRef(new Map<string, HTMLButtonElement>());
  useEffect(() => {
    if (!selectedId) return;
    const el = refs.current.get(selectedId);
    if (el && document.activeElement !== el && !document.querySelector("dialog[open], [role='menu']")) {
      const inList = el.closest(".ax-feed")?.contains(document.activeElement) || document.activeElement === document.body || document.activeElement?.id === "main";
      if (inList) el.focus({ preventScroll: false });
      el.scrollIntoView?.({ block: "nearest" });
    }
  }, [selectedId]);

  const onContext = (e: MouseEvent, item: FeedItem) => {
    e.preventDefault();
    onSelect(item.id, false);
    openMenu(e.clientX, e.clientY, item);
  };
  const onRowKey = (e: KeyboardEvent<HTMLButtonElement>, item: FeedItem) => {
    if ((e.shiftKey && e.key === "F10") || e.key === "ContextMenu") {
      e.preventDefault();
      const r = e.currentTarget.getBoundingClientRect();
      openMenu(r.left + 24, r.bottom - 4, item);
    }
  };

  if (items.length === 0) {
    return (
      <div className="ax-feed__empty" role="status">
        <p className="ax-feed__empty-title">All clear</p>
        <p className="ax-muted">Nothing left in {label.toLowerCase()}.{tagFilter ? " Clear the tag filter to see more." : ""}</p>
      </div>
    );
  }

  return (
    <ul className="ax-feed" aria-label={label} data-testid="feed-list">
      {items.map((item) => {
        const selected = item.id === selectedId;
        return (
          <li key={item.id} className={selected ? "ax-row is-selected" : "ax-row"} data-testid="feed-row" data-id={item.id}>
            <button
              type="button"
              ref={(el) => {
                if (el) refs.current.set(item.id, el);
                else refs.current.delete(item.id);
              }}
              className="ax-row__main"
              aria-current={selected ? "true" : undefined}
              onClick={() => onSelect(item.id, true)}
              onContextMenu={(e) => onContext(e, item)}
              onKeyDown={(e) => onRowKey(e, item)}
            >
              <span className="ax-row__top">
                <Badge tone={KIND_TONE[item.kind]}>{KIND_LABEL[item.kind]}</Badge>
                <span className="ax-row__title">{item.title}</span>
              </span>
              <span className="ax-row__meta">
                <span>{item.source}</span>
                <span aria-hidden="true">·</span>
                <span>{item.created_at}</span>
                {item.tags.map((t) => (
                  <span key={t} className="ax-row__tag">
                    #{t}
                  </span>
                ))}
              </span>
            </button>
            <div className="ax-row__actions" role="group" aria-label={`Actions for ${item.title}`}>
              <button type="button" className="ax-iconbtn" onClick={() => onDone(item)} aria-keyshortcuts="E" title="Mark done (E)">
                <span aria-hidden="true">✓</span>
                <span className="ax-visually-hidden">Mark done</span>
              </button>
              <button type="button" className="ax-iconbtn" onClick={() => onRemind(item)} aria-keyshortcuts="H" title="Remind me later (H)">
                <span aria-hidden="true">⏰</span>
                <span className="ax-visually-hidden">Remind me later</span>
              </button>
              <button
                type="button"
                className="ax-iconbtn"
                aria-haspopup="menu"
                title="More actions (Shift+F10)"
                onClick={(e) => {
                  const r = e.currentTarget.getBoundingClientRect();
                  onSelect(item.id, false);
                  openMenu(r.left, r.bottom + 4, item);
                }}
              >
                <span aria-hidden="true">⋯</span>
                <span className="ax-visually-hidden">More actions</span>
              </button>
            </div>
          </li>
        );
      })}
      <li className="ax-feed__tags" aria-label="Filter by tag">
        <TagList tags={[...new Set(items.flatMap((i) => i.tags))]} onSelect={onTag} active={tagFilter} />
      </li>
    </ul>
  );
}
