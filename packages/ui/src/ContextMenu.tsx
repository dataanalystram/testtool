import { useCallback, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Kbd } from "./Kbd";

export interface ContextMenuItem {
  id: string;
  label: string;
  /** Display hint, e.g. "E" or "Ctrl K". */
  shortcut?: string;
  onSelect: () => void;
  /** When set the item is disabled and this text says why (honest disabled states). */
  disabledReason?: string;
  danger?: boolean;
}

interface OpenState {
  x: number;
  y: number;
  items: ContextMenuItem[];
  label: string;
  returnFocus: HTMLElement | null;
}

/**
 * Right-click / keyboard (Shift+F10, ContextMenu key) menu. Own implementation (no scroll lock, no
 * injected <style>), WAI-ARIA menu pattern: arrow keys, Home/End, Enter/Space, Escape returns focus.
 */
export function useContextMenu() {
  const [state, setState] = useState<OpenState | null>(null);
  const open = useCallback((x: number, y: number, label: string, items: ContextMenuItem[]) => {
    const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setState({ x, y, items, label, returnFocus: active });
  }, []);
  const close = useCallback(() => {
    setState((s) => {
      s?.returnFocus?.focus();
      return null;
    });
  }, []);
  const element = state ? <ContextMenuSurface {...state} onClose={close} /> : null;
  return { open, close, element, isOpen: state !== null };
}

function ContextMenuSurface({ x, y, items, label, onClose }: OpenState & { onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: x, top: y });
  const enabled = items.filter((i) => !i.disabledReason);
  const [active, setActive] = useState(0);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    setPos({ left: Math.max(4, Math.min(x, window.innerWidth - r.width - 4)), top: Math.max(4, Math.min(y, window.innerHeight - r.height - 4)) });
  }, [x, y]);

  useEffect(() => {
    const first = ref.current?.querySelector<HTMLElement>('[role="menuitem"]:not([aria-disabled="true"])');
    first?.focus();
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) onClose();
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("blur", onClose);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("blur", onClose);
    };
  }, [onClose]);

  const focusAt = (i: number) => {
    const nodes = ref.current?.querySelectorAll<HTMLElement>('[role="menuitem"]:not([aria-disabled="true"])');
    if (!nodes || nodes.length === 0) return;
    const n = (i + nodes.length) % nodes.length;
    setActive(n);
    nodes[n]?.focus();
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape" || e.key === "Tab") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      focusAt(active + 1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      focusAt(active - 1);
    } else if (e.key === "Home") {
      e.preventDefault();
      focusAt(0);
    } else if (e.key === "End") {
      e.preventDefault();
      focusAt(enabled.length - 1);
    }
    e.stopPropagation();
  };

  return (
    <div ref={ref} role="menu" aria-label={label} className="ax-ctxmenu" style={{ left: pos.left, top: pos.top }} onKeyDown={onKeyDown} tabIndex={-1} data-testid="context-menu">
      {items.map((i) => (
        <MenuRow
          key={i.id}
          item={i}
          onRun={() => {
            onClose();
            i.onSelect();
          }}
        />
      ))}
    </div>
  );
}

function MenuRow({ item, onRun }: { item: ContextMenuItem; onRun: () => void }): ReactNode {
  const disabled = !!item.disabledReason;
  return (
    <div
      role="menuitem"
      tabIndex={-1}
      aria-disabled={disabled || undefined}
      className={item.danger ? "ax-ctxmenu__item is-danger" : "ax-ctxmenu__item"}
      title={item.disabledReason}
      onClick={() => !disabled && onRun()}
      onKeyDown={(e) => {
        if (!disabled && (e.key === "Enter" || e.key === " ")) {
          e.preventDefault();
          onRun();
        }
      }}
    >
      <span className="ax-ctxmenu__label">
        {item.label}
        {disabled && <span className="ax-ctxmenu__why">{item.disabledReason}</span>}
      </span>
      {item.shortcut && <Kbd keys={item.shortcut} />}
    </div>
  );
}
