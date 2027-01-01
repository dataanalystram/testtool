import { cx } from "./cx";

const TONES = ["t1", "t2", "t3", "t4", "t5", "t6"] as const;

/**
 * Deterministic tone per tag name. Kept for API compatibility; v2 renders every tag in one neutral style
 * (docs/design/AXIOM_DESIGN_SYSTEM.md §6: colour is reserved for risk, caution and the accent).
 */
export function tagTone(tag: string): (typeof TONES)[number] {
  let h = 0;
  for (let i = 0; i < tag.length; i++) h = (h * 31 + tag.charCodeAt(i)) >>> 0;
  return TONES[h % TONES.length] ?? "t1";
}

export interface TagListProps {
  tags: string[];
  /** When given, tags render as toggle buttons (e.g. to filter a list by tag). */
  onSelect?: (tag: string) => void;
  /** Tag currently used as a filter (pressed state). */
  active?: string | null;
  /** When given, each tag gets a remove button. */
  onRemove?: (tag: string) => void;
  className?: string;
}

export function TagList({ tags, onSelect, active, onRemove, className }: TagListProps) {
  if (tags.length === 0) return null;
  return (
    <ul className={cx("ax-tags", className)} aria-label="Tags">
      {tags.map((t) => (
        <li key={t} className={cx("ax-tag", onRemove && "ax-tag--removable")} data-tone={tagTone(t)}>
          {onSelect ? (
            <button type="button" className="ax-tag__btn" aria-pressed={active === t} onClick={() => onSelect(t)}>
              #{t}
            </button>
          ) : (
            <span>#{t}</span>
          )}
          {onRemove && (
            <button type="button" className="ax-tag__remove" onClick={() => onRemove(t)}>
              <span aria-hidden="true">×</span>
              <span className="ax-visually-hidden">Remove tag {t}</span>
            </button>
          )}
        </li>
      ))}
    </ul>
  );
}
