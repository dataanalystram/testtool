import { BackendPending, Kbd, PageHeader, SplitPane, TagList, useContextMenu, type ContextMenuItem } from "@axiom/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useApi } from "@/api/ApiContext";
import type { Paged } from "@/api/contracts";
import type { FeedItem, LinkRef } from "@/api/views";
import { useAuth } from "@/auth/AuthContext";
import { useActions, type Action } from "@/commands/CommandContext";
import { AgentPanel } from "./AgentPanel";
import { FeedDetail, type Note } from "./FeedDetail";
import { FeedList } from "./FeedList";
import { counts, moveIndex, nextAfterRemoval, visibleItems, type FeedTab } from "./feedLogic";

const DESCRIPTION = "One triage feed for risks, approvals, tasks and agent drafts. J/K move · E done · H remind · A agent panel · ⌘/Ctrl K for every action.";

/** Home: unified triage feed. Real mode is honest (feed API pending); the populated feed exists only with dev-only mocks. */
export function HomePage() {
  const { mock } = useAuth();
  return (
    <div className="ax-home" data-module="home">
      <PageHeader title="Home" description={DESCRIPTION} />
      {mock ? <TriageWorkspace /> : <PendingHome />}
    </div>
  );
}

function PendingHome() {
  return (
    <div className="ax-home__pending">
      <BackendPending module="The unified triage feed" workstream="F/G/I — risks, approvals, tasks, agent drafts" contract="GET /api/v1/feed (planned)">
        <p>When those APIs land, this list fills with Signal (needs you) and Noise (informational) items. Everything is keyboard-first:</p>
        <ul className="ax-hints">
          <li>
            <Kbd keys="J" /> <Kbd keys="K" /> move · <Kbd keys="E" /> mark done · <Kbd keys="H" /> remind later
          </li>
          <li>
            <Kbd keys="A" /> agent draft panel (review → edit → approve) · right-click or <Kbd keys="Shift F10" /> for the row menu
          </li>
          <li>
            <Kbd keys="Ctrl K" /> command menu · <Kbd keys="?" /> all shortcuts
          </li>
        </ul>
      </BackendPending>
    </div>
  );
}

function TriageWorkspace() {
  const api = useApi();
  const qc = useQueryClient();
  const feed = useQuery({ queryKey: ["feed"], queryFn: ({ signal }) => api.listFeed(signal) });
  const linkQ = useQuery({ queryKey: ["linkables"], queryFn: ({ signal }) => api.listLinkables(signal) });
  const [tab, setTab] = useState<FeedTab>("signal");
  const [tagFilter, setTagFilter] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [agentOpen, setAgentOpen] = useState(false);
  const [mobileDetail, setMobileDetail] = useState(false);
  const [notes, setNotes] = useState<Record<string, Note[]>>({});
  const [announce, setAnnounce] = useState("");
  const noteRef = useRef<HTMLInputElement>(null);
  const menu = useContextMenu();

  const all = useMemo(() => feed.data?.items ?? [], [feed.data]);
  const list = useMemo(() => visibleItems(all, tab, tagFilter), [all, tab, tagFilter]);
  const n = counts(all);
  const index = list.findIndex((i) => i.id === selectedId);
  const selected = index >= 0 ? list[index] : undefined;
  const linkables: LinkRef[] = linkQ.data?.items ?? [];
  // Keyboard actions read the live selection (not a render-time closure) so a key pressed right after a
  // state change never acts on a stale row.
  const live = useRef({ list, index, selected });
  live.current = { list, index, selected };

  useEffect(() => {
    if (!selected && list.length > 0) setSelectedId(list[0]?.id ?? null);
  }, [selected, list]);
  useEffect(() => {
    document.documentElement.dataset.itembar = mobileDetail && selected ? "1" : "0";
    return () => {
      delete document.documentElement.dataset.itembar;
    };
  }, [mobileDetail, selected]);

  const patch = (id: string, f: (i: FeedItem) => FeedItem) =>
    qc.setQueryData<Paged<FeedItem>>(["feed"], (old) => (old ? { ...old, items: old.items.map((i) => (i.id === id ? f(i) : i)) } : old));

  const close = useMutation({
    mutationFn: ({ item, how }: { item: FeedItem; how: "done" | "reminded" }) => (how === "done" ? api.markFeedDone(item.id) : api.remindFeed(item.id)),
    onMutate: ({ item, how }) => {
      // Optimistic: the row leaves the list immediately; selection moves to the next row.
      const prev = qc.getQueryData<Paged<FeedItem>>(["feed"]);
      const cur = live.current.list;
      const i = cur.findIndex((x) => x.id === item.id);
      setSelectedId(nextAfterRemoval(cur, i));
      patch(item.id, (x) => ({ ...x, status: how }));
      setAnnounce(`${how === "done" ? "Marked done" : "Will remind you later"}: ${item.title} (mock session — not saved to a backend)`);
      return { prev };
    },
    onError: (_e, _v, ctx) => {
      if (ctx?.prev) qc.setQueryData(["feed"], ctx.prev);
      setAnnounce("That change failed and was undone.");
    },
  });

  const done = (item?: FeedItem) => item && close.mutate({ item, how: "done" });
  const remind = (item?: FeedItem) => item && close.mutate({ item, how: "reminded" });
  const select = (id: string, open: boolean) => {
    setSelectedId(id);
    if (open) setMobileDetail(true);
  };
  const move = (d: number) => {
    const { list: cur, index: at } = live.current;
    const i = moveIndex(at, d, cur.length);
    if (i >= 0) setSelectedId(cur[i]?.id ?? null);
  };
  const switchTab = (t: FeedTab) => {
    setTab(t);
    setSelectedId(null);
  };
  const addTag = (item: FeedItem, tag: string) => patch(item.id, (x) => (x.tags.includes(tag) ? x : { ...x, tags: [...x.tags, tag] }));
  const removeTag = (item: FeedItem, tag: string) => patch(item.id, (x) => ({ ...x, tags: x.tags.filter((t) => t !== tag) }));

  const menuItems = (item: FeedItem): ContextMenuItem[] => [
    { id: "open", label: "Open", shortcut: "Enter", onSelect: () => select(item.id, true) },
    { id: "done", label: "Mark done", shortcut: "E", onSelect: () => done(item) },
    { id: "remind", label: "Remind me later", shortcut: "H", onSelect: () => remind(item) },
    { id: "agent", label: "Open agent panel", shortcut: "A", onSelect: () => (setSelectedId(item.id), setAgentOpen(true)), disabledReason: item.draft ? undefined : "No agent draft on this item" },
    { id: "note", label: "Add a note with @-links", shortcut: "C", onSelect: () => (setSelectedId(item.id), setMobileDetail(true), requestAnimationFrame(() => noteRef.current?.focus())) },
    ...item.tags.map((t) => ({ id: `tag-${t}`, label: `Show only #${t}`, onSelect: () => setTagFilter(t) })),
  ];
  const openMenu = (x: number, y: number, item: FeedItem) => menu.open(x, y, `Actions for ${item.title}`, menuItems(item));

  const none = selected ? undefined : "Select an item first";
  const actions = useMemo<Action[]>(
    () => [
      { id: "feed-next", title: "Next item", section: "Feed", shortcut: "j", keywords: ["down"], run: () => move(1) },
      { id: "feed-prev", title: "Previous item", section: "Feed", shortcut: "k", keywords: ["up"], run: () => move(-1) },
      { id: "feed-open", title: "Open selected item", section: "Feed", shortcut: "o", run: () => live.current.selected && select(live.current.selected.id, true), disabledReason: none },
      { id: "feed-done", title: "Mark done", section: "Feed", shortcut: "e", keywords: ["archive", "complete"], run: () => done(live.current.selected), disabledReason: none },
      { id: "feed-remind", title: "Remind me later", section: "Feed", shortcut: "h", keywords: ["snooze"], run: () => remind(live.current.selected), disabledReason: none },
      { id: "feed-agent", title: agentOpen ? "Close agent panel" : "Open agent panel", section: "Feed", shortcut: "a", keywords: ["ai", "draft", "approve"], run: () => setAgentOpen((o) => !o), disabledReason: none },
      { id: "feed-note", title: "Add a note with @-links", section: "Feed", shortcut: "c", keywords: ["comment", "mention"], run: () => noteRef.current?.focus(), disabledReason: none },
      { id: "feed-signal", title: "Show Signal (needs you)", section: "Feed", shortcut: "1", run: () => switchTab("signal") },
      { id: "feed-noise", title: "Show Noise (informational)", section: "Feed", shortcut: "2", run: () => switchTab("noise") },
      { id: "feed-clear-tag", title: "Clear tag filter", section: "Feed", run: () => setTagFilter(null), disabledReason: tagFilter ? undefined : "No tag filter active" },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps -- handlers read `live`; deps only refresh titles/disabled states
    [none, agentOpen, tagFilter],
  );
  useActions("home-feed", actions);

  const onTabKey = (e: KeyboardEvent<HTMLButtonElement>) => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault();
      const t = tab === "signal" ? "noise" : "signal";
      switchTab(t);
      document.getElementById(`tab-${t}`)?.focus();
    }
  };

  const tagsInView = [...new Set(all.filter((i) => i.status === "open" && i.signal === (tab === "signal")).flatMap((i) => i.tags))];

  return (
    <div className="ax-triage" data-testid="triage">
      <div className="ax-triage__bar">
        <div role="tablist" aria-label="Feed priority" className="ax-tabs">
          {(["signal", "noise"] as const).map((t) => (
            <button
              key={t}
              id={`tab-${t}`}
              type="button"
              role="tab"
              aria-selected={tab === t}
              aria-controls="feed-panel"
              tabIndex={tab === t ? 0 : -1}
              className="ax-tab"
              onClick={() => switchTab(t)}
              onKeyDown={onTabKey}
            >
              {t === "signal" ? "Signal" : "Noise"} <span className="ax-tab__count">{n[t]}</span>
            </button>
          ))}
        </div>
        <div className="ax-triage__tags">
          <span className="ax-muted">Tags:</span>
          <TagList tags={tagsInView} onSelect={(t) => setTagFilter((cur) => (cur === t ? null : t))} active={tagFilter} />
        </div>
      </div>
      <div id="feed-panel" role="tabpanel" aria-labelledby={`tab-${tab}`} className="ax-triage__panel">
        {feed.isLoading ? (
          <p className="ax-muted">Loading feed…</p>
        ) : feed.error ? (
          <p className="ax-error">Could not load the feed: {(feed.error as Error).message}</p>
        ) : (
          <SplitPane
            label="Resize feed list"
            storageKey="axiom.split.home"
            mobileView={mobileDetail && selected ? "secondary" : "primary"}
            primary={<FeedList items={list} selectedId={selectedId} label={tab === "signal" ? "Signal feed" : "Noise feed"} onSelect={select} openMenu={openMenu} onDone={done} onRemind={remind} tagFilter={tagFilter} />}
            secondary={
              selected ? (
                <div className={agentOpen ? "ax-reading has-agent" : "ax-reading"}>
                  <FeedDetail
                    item={selected}
                    linkables={linkables}
                    notes={notes[selected.id] ?? []}
                    onAddNote={(note) => setNotes((m) => ({ ...m, [selected.id]: [...(m[selected.id] ?? []), note] }))}
                    onAddTag={(t) => addTag(selected, t)}
                    onRemoveTag={(t) => removeTag(selected, t)}
                    onDone={() => done(selected)}
                    onRemind={() => remind(selected)}
                    onAgent={() => setAgentOpen((o) => !o)}
                    agentOpen={agentOpen}
                    onBack={() => setMobileDetail(false)}
                    noteRef={noteRef}
                  />
                  {agentOpen && <AgentPanel item={selected} mock onClose={() => setAgentOpen(false)} />}
                </div>
              ) : (
                <div className="ax-reading ax-reading--empty">
                  <p className="ax-muted">Select an item to read it here.</p>
                </div>
              )
            }
          />
        )}
      </div>
      {selected && mobileDetail && (
        <div className="ax-itembar" role="toolbar" aria-label="Selected item actions" data-testid="item-bar">
          <button type="button" className="ax-itembar__btn" onClick={() => done(selected)}>
            <span aria-hidden="true">✓</span> Done
          </button>
          <button type="button" className="ax-itembar__btn" onClick={() => remind(selected)}>
            <span aria-hidden="true">⏰</span> Remind
          </button>
          <button type="button" className="ax-itembar__btn" onClick={() => setAgentOpen((o) => !o)} aria-pressed={agentOpen}>
            <span aria-hidden="true">✦</span> Agent
          </button>
          <button
            type="button"
            className="ax-itembar__btn"
            aria-haspopup="menu"
            onClick={(e) => {
              const r = e.currentTarget.getBoundingClientRect();
              openMenu(r.left, r.top - 8, selected);
            }}
          >
            <span aria-hidden="true">⋯</span> More
          </button>
        </div>
      )}
      <p className="ax-visually-hidden" role="status" aria-live="polite" data-testid="feed-status">
        {announce}
      </p>
      {menu.element}
    </div>
  );
}
