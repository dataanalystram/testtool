import { useCallback, useEffect, useRef, useState, type KeyboardEvent, type PointerEvent, type ReactNode } from "react";
import { cx } from "./cx";

export interface SplitPaneProps {
  /** Accessible name of the resize handle, e.g. "Resize feed list". */
  label: string;
  /** Primary (left) pane, e.g. a list. */
  primary: ReactNode;
  /** Secondary (right) pane, e.g. a reading pane. */
  secondary: ReactNode;
  /** Initial width of the primary pane in px. */
  initial?: number;
  min?: number;
  max?: number;
  /** localStorage key for the width (a UI preference only; never data or tokens). */
  storageKey?: string;
  /** On narrow screens only one pane is visible; this selects it. */
  mobileView?: "primary" | "secondary";
  className?: string;
}

const STEP = 16;

function readWidth(key: string | undefined, fallback: number): number {
  if (!key) return fallback;
  try {
    const v = Number(window.localStorage.getItem(key));
    return Number.isFinite(v) && v > 0 ? v : fallback;
  } catch {
    return fallback;
  }
}

/**
 * Resizable two-pane layout (list + reading pane). The separator follows the WAI-ARIA window splitter
 * pattern: focusable, arrow keys / Home / End resize, aria-valuenow reports the width. Width is applied
 * through the CSSOM (React style prop), which CSP style-src 'self' permits.
 */
export function SplitPane({ label, primary, secondary, initial = 380, min = 260, max = 720, storageKey, mobileView = "primary", className }: SplitPaneProps) {
  const [width, setWidth] = useState(() => Math.min(max, Math.max(min, readWidth(storageKey, initial))));
  const drag = useRef<{ startX: number; startW: number } | null>(null);
  const primaryId = useRef(`ax-split-${Math.random().toString(36).slice(2, 9)}`).current;

  const clamp = useCallback((w: number) => Math.min(max, Math.max(min, Math.round(w))), [min, max]);

  useEffect(() => {
    if (!storageKey) return;
    try {
      window.localStorage.setItem(storageKey, String(width));
    } catch {
      /* preference not persisted */
    }
  }, [storageKey, width]);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const next =
      e.key === "ArrowLeft" ? width - STEP : e.key === "ArrowRight" ? width + STEP : e.key === "Home" ? min : e.key === "End" ? max : null;
    if (next === null) return;
    e.preventDefault();
    setWidth(clamp(next));
  };
  const onPointerDown = (e: PointerEvent<HTMLDivElement>) => {
    drag.current = { startX: e.clientX, startW: width };
    e.currentTarget.setPointerCapture?.(e.pointerId);
  };
  const onPointerMove = (e: PointerEvent<HTMLDivElement>) => {
    if (drag.current) setWidth(clamp(drag.current.startW + e.clientX - drag.current.startX));
  };
  const onPointerUp = () => {
    drag.current = null;
  };

  return (
    <div className={cx("ax-split", className)} data-mobile-view={mobileView}>
      <div id={primaryId} className="ax-split__primary" style={{ flexBasis: `${width}px` }}>
        {primary}
      </div>
      {/* WAI-ARIA window splitter: a focusable separator is interactive (jsx-a11y treats separator as non-interactive). */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex, jsx-a11y/no-noninteractive-element-interactions */}
      <div
        className="ax-split__handle"
        role="separator"
        aria-orientation="vertical"
        aria-label={label}
        aria-controls={primaryId}
        aria-valuenow={width}
        aria-valuemin={min}
        aria-valuemax={max}
        tabIndex={0}
        onKeyDown={onKeyDown}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
        data-testid="split-handle"
      />
      <div className="ax-split__secondary">{secondary}</div>
    </div>
  );
}
