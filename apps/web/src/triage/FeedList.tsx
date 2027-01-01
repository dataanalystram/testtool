import { Icon } from "@axiom/ui";
import { useEffect, useRef, type KeyboardEvent, type MouseEvent } from "react";
import type { FeedItem, FeedKind } from "@/api/views";
import { LabelBadge, When } from "@/live/common";
import { displayName, displaySource } from "@/live/format";

export const KIND_LABEL: Record<FeedKind, string> = { risk: "Risk", approval: "Approval", task: "Task", agent_draft: "Agent draft" };

export interface FeedListProps {
  items: FeedItem[];
  selectedId: string | null;
  label: string;
  onSelect: (id: string, open: boolean) => void;
  openMenu: (x: number, y: number, item: FeedItem) => void;
  onDone: (item: FeedItem) => void;
  onRemind: (item: FeedItem) => void;
  tagFilter: string | null;
}

/**
 * Dense triage list. Each row has one primary button (select/open) plus hover/focus row actions; right-click,
 * Shift+F10 or the context-menu key open the row menu. j/k move the selection (registered by HomePage).
 */
export function FeedList({ items, selectedId, label, onSelect, openMenu, onDone, onRemind, tagFilter }: FeedListProps) {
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
        <p className="ax-feed__empty-title">Nothing left to triage</p>
        <p className="ax-muted">{tagFilter ? "Clear the tag filter to see the rest of " + label.toLowerCase() + "." : `You have cleared ${label.toLowerCase()}. New items arrive here as the server classifies them.`}</p>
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
              <span className={`ax-kind ax-kind--${item.kind}`} aria-hidden="true" />
              <span className="ax-row__body">
                <span className="ax-row__top">
                  <span className="ax-visually-hidden">{KIND_LABEL[item.kind]}: </span>
                  <span className="ax-row__title" title={displayName(item.title)}>{displayName(item.title)}</span>
                  <When iso={item.created_at} />
                </span>
                <span className="ax-row__meta">
                  <span className={`ax-row__kindtxt ax-row__kindtxt--${item.kind}`} aria-hidden="true">
                    {KIND_LABEL[item.kind]}
                  </span>
                  <span className="ax-row__source">{displaySource(item.source)}</span>
                  {item.label ? <LabelBadge label={item.label} /> : null}
                </span>
              </span>
            </button>
            <div className="ax-row__actions" role="group" aria-label={`Actions for ${item.title}`}>
              <button type="button" className="ax-iconbtn" onClick={() => onDone(item)} aria-keyshortcuts="E" title="Mark done (E)">
                <Icon name="check" />
                <span className="ax-visually-hidden">Mark done</span>
              </button>
              <button type="button" className="ax-iconbtn" onClick={() => onRemind(item)} aria-keyshortcuts="H" title="Remind me later (H)">
                <Icon name="clock" />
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
                <Icon name="more" />
                <span className="ax-visually-hidden">More actions</span>
              </button>
            </div>
          </li>
        );
      })}
    </ul>
  );
}
