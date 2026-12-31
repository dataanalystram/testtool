import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import type { ReactNode } from "react";

export interface MenuItem {
  id: string;
  label: ReactNode;
  onSelect?: () => void;
  disabled?: boolean;
}

/** Radix DropdownMenu used non-modal (no scroll-lock style injection; CSP-safe). Keyboard and ARIA handled by Radix. */
export function Menu({ trigger, label, items, header }: { trigger: ReactNode; label: string; items: MenuItem[]; header?: ReactNode }) {
  return (
    <DropdownMenu.Root modal={false}>
      <DropdownMenu.Trigger asChild>{trigger}</DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content className="ax-menu" aria-label={label} sideOffset={6} align="end">
          {header && <div className="ax-menu__header">{header}</div>}
          {items.map((i) => (
            <DropdownMenu.Item key={i.id} className="ax-menu__item" disabled={i.disabled} onSelect={i.onSelect}>
              {i.label}
            </DropdownMenu.Item>
          ))}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}
