import { Button } from "@axiom/ui";
import { useId, useRef, useState, type KeyboardEvent } from "react";
import type { LinkRef } from "@/api/views";
import { filterLinkables, mentionQuery } from "./feedLogic";

export interface MentionInputProps {
  label: string;
  linkables: LinkRef[];
  onSubmit: (text: string, links: LinkRef[]) => void;
  submitLabel?: string;
  disabledReason?: string;
  inputRef?: React.Ref<HTMLInputElement>;
}

/**
 * Note field with @-linking: typing "@" opens a listbox of linkable objects (ARIA 1.2 combobox).
 * ↑/↓ choose, Enter or Tab inserts "@Label", Escape closes. Enter with the list closed submits.
 */
export function MentionInput({ label, linkables, onSubmit, submitLabel = "Add note", disabledReason, inputRef }: MentionInputProps) {
  const id = useId();
  const [text, setText] = useState("");
  const [links, setLinks] = useState<LinkRef[]>([]);
  const [q, setQ] = useState<{ start: number; query: string } | null>(null);
  const [active, setActive] = useState(0);
  const local = useRef<HTMLInputElement | null>(null);
  const options = q ? filterLinkables(linkables, q.query) : [];
  const open = q !== null && options.length > 0;

  const update = (value: string, caret: number) => {
    setText(value);
    setQ(mentionQuery(value, caret));
    setActive(0);
  };

  const choose = (l: LinkRef) => {
    if (!q) return;
    const caretEnd = q.start + 1 + q.query.length;
    const next = `${text.slice(0, q.start)}@${l.label} ${text.slice(caretEnd)}`;
    setText(next);
    setLinks((ls) => (ls.some((x) => x.kind === l.kind && x.id === l.id) ? ls : [...ls, l]));
    setQ(null);
    const pos = q.start + l.label.length + 2;
    requestAnimationFrame(() => local.current?.setSelectionRange(pos, pos));
  };

  const submit = () => {
    const t = text.trim();
    if (!t) return;
    onSubmit(t, links.filter((l) => t.includes(`@${l.label}`)));
    setText("");
    setLinks([]);
    setQ(null);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (open && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      e.preventDefault();
      setActive((a) => (e.key === "ArrowDown" ? Math.min(a + 1, options.length - 1) : Math.max(a - 1, 0)));
    } else if (open && (e.key === "Enter" || e.key === "Tab")) {
      e.preventDefault();
      const o = options[active];
      if (o) choose(o);
    } else if (open && e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      setQ(null);
    } else if (e.key === "Enter") {
      e.preventDefault();
      submit();
    }
  };

  const setRefs = (el: HTMLInputElement | null) => {
    local.current = el;
    if (typeof inputRef === "function") inputRef(el);
    else if (inputRef && typeof inputRef === "object") (inputRef as React.MutableRefObject<HTMLInputElement | null>).current = el;
  };

  return (
    <div className="ax-mention">
      <label htmlFor={`${id}-in`} className="ax-mention__label">
        {label}
      </label>
      <div className="ax-mention__row">
        <input
          ref={setRefs}
          id={`${id}-in`}
          className="ax-mention__input"
          role="combobox"
          aria-expanded={open}
          aria-controls={`${id}-list`}
          aria-autocomplete="list"
          aria-activedescendant={open && options[active] ? `${id}-o-${active}` : undefined}
          aria-describedby={`${id}-hint`}
          placeholder="Write a note — type @ to link an entity, document, evidence or outcome"
          value={text}
          disabled={!!disabledReason}
          onChange={(e) => update(e.target.value, e.target.selectionStart ?? e.target.value.length)}
          onKeyDown={onKeyDown}
          onBlur={() => setTimeout(() => setQ(null), 150)}
          data-testid="mention-input"
        />
        <Button size="sm" onClick={submit} disabled={!!disabledReason || !text.trim()}>
          {submitLabel}
        </Button>
      </div>
      <p id={`${id}-hint`} className="ax-mention__hint">
        {disabledReason ?? "@ links objects with a live preview. Enter adds the note."}
      </p>
      <ul id={`${id}-list`} role="listbox" aria-label="Link suggestions" className="ax-mention__list" hidden={!open}>
        {options.map((o, i) => (
          <li
            key={`${o.kind}-${o.id}`}
            id={`${id}-o-${i}`}
            role="option"
            aria-selected={i === active}
            className={i === active ? "ax-mention__opt is-active" : "ax-mention__opt"}
            onMouseDown={(e) => {
              e.preventDefault();
              choose(o);
            }}
            onKeyDown={() => undefined}
          >
            <span className="ax-mention__kind">{o.kind}</span> {o.label}
          </li>
        ))}
      </ul>
    </div>
  );
}
