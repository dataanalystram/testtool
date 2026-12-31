import type { ReactNode } from "react";
import { cx } from "./cx";

export function Card({ title, actions, children, className }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cx("ax-card", className)}>
      {(title || actions) && (
        <header className="ax-card__header">
          {title && <h2 className="ax-card__title">{title}</h2>}
          {actions && <div className="ax-card__actions">{actions}</div>}
        </header>
      )}
      <div className="ax-card__body">{children}</div>
    </section>
  );
}
