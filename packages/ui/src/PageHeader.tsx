import type { ReactNode } from "react";

export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="ax-page-header">
      <div>
        <h1 className="ax-page-header__title">{title}</h1>
        {description && <p className="ax-page-header__desc">{description}</p>}
      </div>
      {actions && <div className="ax-page-header__actions">{actions}</div>}
    </div>
  );
}
