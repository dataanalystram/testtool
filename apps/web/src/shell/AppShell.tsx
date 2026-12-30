import { Button, MockBanner } from "@axiom/ui";
import { useCallback, useEffect, useState } from "react";
import { Link, Outlet, useLocation } from "react-router";
import { useAuth } from "@/auth/AuthContext";
import { useTheme } from "@/theme/theme";
import { Breadcrumbs } from "./Breadcrumbs";
import { CommandPalette } from "./CommandPalette";
import { SideNav } from "./SideNav";
import { TenantSwitcher } from "./TenantSwitcher";
import { UserMenu } from "./UserMenu";

export function AppShell() {
  const { mock } = useAuth();
  const { resolved, toggle } = useTheme();
  const [navOpen, setNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const { pathname } = useLocation();

  useEffect(() => setNavOpen(false), [pathname]);

  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen(true);
      } else if (e.key === "Escape") {
        setNavOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const closePalette = useCallback(() => setPaletteOpen(false), []);

  return (
    <div className="ax-app" data-nav-open={navOpen ? "true" : "false"}>
      <a className="ax-skip-link" href="#main">
        Skip to content
      </a>
      {mock && <MockBanner />}
      <header className="ax-topbar">
        <Button
          variant="ghost"
          size="sm"
          className="ax-topbar__menu"
          aria-label={navOpen ? "Close navigation" : "Open navigation"}
          aria-expanded={navOpen}
          aria-controls="ax-sidenav"
          onClick={() => setNavOpen((o) => !o)}
        >
          <span aria-hidden="true">☰</span>
        </Button>
        <Link to="/" className="ax-brand">
          <span aria-hidden="true" className="ax-brand__mark" />
          <span>Wigmore Axiom</span>
        </Link>
        <Button variant="secondary" size="sm" className="ax-topbar__search" onClick={() => setPaletteOpen(true)} aria-label="Search modules (Ctrl+K)" aria-keyshortcuts="Control+K Meta+K" data-testid="open-palette">
          <span>Search modules</span>
          <kbd className="ax-kbd">Ctrl K</kbd>
        </Button>
        <div className="ax-topbar__right">
          <TenantSwitcher />
          <Button variant="ghost" size="sm" onClick={toggle} aria-label={`Switch to ${resolved === "dark" ? "light" : "dark"} theme`} data-testid="theme-toggle">
            <span aria-hidden="true">{resolved === "dark" ? "☀" : "☾"}</span>
          </Button>
          <UserMenu />
        </div>
      </header>
      <div className="ax-body">
        <aside className="ax-sidebar">
          <SideNav id="ax-sidenav" onNavigate={() => setNavOpen(false)} />
        </aside>
        {/* Pointer-only convenience; keyboard users close via Escape or the menu button. */}
        {/* eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-static-element-interactions */}
        {navOpen && <div className="ax-scrim" aria-hidden="true" onClick={() => setNavOpen(false)} />}
        <main id="main" className="ax-main" tabIndex={-1}>
          <Breadcrumbs />
          <Outlet />
        </main>
      </div>
      <CommandPalette open={paletteOpen} onClose={closePalette} />
    </div>
  );
}
