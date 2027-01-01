import { Button, Icon, Kbd, MockBanner } from "@axiom/ui";
import { useEffect, useMemo, useState } from "react";
import { Link, Outlet, useLocation, useNavigate } from "react-router";
import { useAuth } from "@/auth/AuthContext";
import { CommandProvider, useActions, useCommands, type Action } from "@/commands/CommandContext";
import { ariaKeys, hintOf } from "@/commands/keys";
import { useTheme } from "@/theme/theme";
import { BottomBar } from "./BottomBar";
import { Breadcrumbs } from "./Breadcrumbs";
import { APPLE, CommandPalette } from "./CommandPalette";
import { ShortcutsDialog } from "./ShortcutsDialog";
import { SideNav } from "./SideNav";
import { TenantSwitcher } from "./TenantSwitcher";
import { UserMenu } from "./UserMenu";

export function AppShell() {
  return (
    <CommandProvider>
      <Shell />
    </CommandProvider>
  );
}

function Shell() {
  const { mock, signOut } = useAuth();
  const { resolved, toggle } = useTheme();
  const { setPaletteOpen, setHelpOpen } = useCommands();
  const navigate = useNavigate();
  const [navOpen, setNavOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const { pathname } = useLocation();

  useEffect(() => setNavOpen(false), [pathname]);
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") setNavOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const shellActions = useMemo<Action[]>(
    () => [
      { id: "go-home", title: "Go to Home", section: "Navigation", shortcut: "g h", keywords: ["inbox", "feed", "triage"], run: () => void navigate("/") },
      { id: "go-approvals", title: "Go to Approvals", section: "Navigation", shortcut: "g a", run: () => void navigate("/automation/approvals") },
      { id: "go-graph", title: "Go to knowledge graph", section: "Navigation", shortcut: "g k", run: () => void navigate("/ontology/graph") },
      { id: "go-session", title: "Go to your session", section: "Navigation", shortcut: "g s", run: () => void navigate("/platform/admin") },
      { id: "toggle-theme", title: `Switch to ${resolved === "dark" ? "light" : "dark"} theme`, section: "View", shortcut: "t", keywords: ["dark", "light", "appearance"], run: toggle },
      { id: "toggle-sidebar", title: collapsed ? "Show sidebar" : "Hide sidebar", section: "View", shortcut: "[", run: () => setCollapsed((c) => !c) },
      { id: "shortcuts", title: "Show keyboard shortcuts", section: "Help", keywords: ["keys", "help"], run: () => setHelpOpen(true) },
      { id: "sign-out", title: "Sign out", section: "Account", run: () => void signOut(), disabledReason: mock ? "Disabled in mock mode" : undefined },
    ],
    [navigate, resolved, toggle, collapsed, setHelpOpen, signOut, mock],
  );
  useActions("shell", shellActions);

  return (
    <div className="ax-app" data-nav-open={navOpen ? "true" : "false"} data-sidebar={collapsed ? "collapsed" : "open"}>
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
          <Icon name="menu" />
        </Button>
        <Link to="/" className="ax-brand">
          <svg aria-hidden="true" className="ax-brand__mark" width="20" height="20" viewBox="0 0 20 20">
            <rect x="1" y="1" width="18" height="18" rx="4" fill="currentColor" />
            <path d="M6 14.5L10 5l4 9.5M7.6 11h4.8" fill="none" stroke="var(--ax-folio)" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span>Axiom</span>
        </Link>
        <Button variant="secondary" size="sm" className="ax-topbar__search" onClick={() => setPaletteOpen(true)} aria-keyshortcuts={ariaKeys("mod+k")} data-testid="open-palette">
          <Icon name="search" />
          <span className="ax-topbar__search-label">Search or run a command</span>
          <Kbd keys={hintOf("mod+k", APPLE)} />
        </Button>
        <div className="ax-topbar__right">
          {!mock && (
            <span className="ax-dataset" title="This console is connected to a synthetic dataset. No customer data is shown.">
              Synthetic dataset
            </span>
          )}
          <TenantSwitcher />
          <Button variant="ghost" size="sm" onClick={toggle} aria-label={`Switch to ${resolved === "dark" ? "light" : "dark"} theme`} aria-keyshortcuts="T" data-testid="theme-toggle">
            <Icon name={resolved === "dark" ? "sun" : "moon"} />
          </Button>
          <UserMenu />
        </div>
      </header>
      <div className="ax-body">
        <aside className="ax-sidebar">
          <SideNav id="ax-sidenav" onNavigate={() => setNavOpen(false)} />
        </aside>
        {/* Pointer-only convenience (aria-hidden); keyboard users close via Escape or the menu button. */}
        {navOpen && <div className="ax-scrim" aria-hidden="true" onClick={() => setNavOpen(false)} />}
        <main id="main" className="ax-main" tabIndex={-1}>
          <Breadcrumbs />
          <Outlet />
        </main>
      </div>
      <BottomBar />
      <CommandPalette />
      <ShortcutsDialog />
    </div>
  );
}
