import { Icon, PageHeader, SplitPane, useContextMenu, type ContextMenuItem } from "@axiom/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useApi } from "@/api/ApiContext";
import type { FeedItem, FeedPage, LinkRef } from "@/api/views";
import { Problem } from "@/live/common";
import { defaultRemindAt } from "@/live/format";
import { useAuth } from "@/auth/AuthContext";
import { useActions, type Action } from "@/commands/CommandContext";
import { AgentPanel } from "./AgentPanel";
import { FeedDetail, type Note } from "./FeedDetail";
import { FeedList } from "./FeedList";
import { counts, moveIndex, nextAfterRemoval, visibleItems, type FeedTab } from "./feedLogic";


/**
 * Home: unified triage feed on the REAL `GET /api/v1/feed` (Signal / Noise decided by the server rule). The
 * dev-only mock session (VITE_AXIOM_MOCKS=1) serves the same shape from MSW and says so in a banner.
 */
export function HomePage() {
  const { mock } = useAuth();
  return (
    <div className="ax-home" data-module="home" data-real={mock ? undefined : "true"}>
      <PageHeader title="Home" />
      <TriageWorkspace mock={mock} />
    </div>
  );
}

function TriageWorkspace({ mock }: { mock: boolean }) {
  const api = useApi();
  const qc = useQueryClient();
  const feed = useQuery({ queryKey: ["feed"], queryFn: ({ signal }) => api.listFeed(signal) });
  // @-link targets: the dev-only mock serves a list; in real mode there is no links API yet, so the targets are
  // the links the server put on feed items the caller can see.
  const linkQ = useQuery({ queryKey: ["linkables"], queryFn: ({ signal }) => api.listLinkables(signal), enabled: mock });
  const [failure, setFailure] = useState<unknown>(null);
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
  const linkables: LinkRef[] = useMemo(() => {
    if (mock) return linkQ.data?.items ?? [];
    const seen = new Map<string, LinkRef>();
    for (const i of all) for (const l of i.links) seen.set(`${l.kind}:${l.id}`, l);
    return [...seen.values()];
  }, [mock, linkQ.data, all]);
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
    qc.setQueryData<FeedPage>(["feed"], (old) => (old ? { ...old, items: old.items.map((i) => (i.id === id ? f(i) : i)) } : old));

  const close = useMutation({
    mutationFn: ({ item, how }: { item: FeedItem; how: "done" | "reminded" }) =>
      how === "done" ? api.markFeedDone(item.id) : api.remindFeed(item.id, defaultRemindAt(new Date())),
    onMutate: async ({ item, how }) => {
      // Optimistic: the row leaves the list immediately; selection moves to the next row. Rolled back on error.
      await qc.cancelQueries({ queryKey: ["feed"] });
      setFailure(null);
      const prev = qc.getQueryData<FeedPage>(["feed"]);
      const prevSelected = live.current.selected?.id ?? null;
      const cur = live.current.list;
      const i = cur.findIndex((x) => x.id === item.id);
      setSelectedId(nextAfterRemoval(cur, i));
      patch(item.id, (x) => ({ ...x, status: how }));
      setAnnounce(`${how === "done" ? "Marked done" : "Will remind you tomorrow at 09:00"}: ${item.title}${mock ? " (mock session — not saved to a backend)" : ""}`);
      return { prev, prevSelected };
    },
    onSuccess: (res, { item }) => {
      // The server answers with the item's stored state; keep it (no refetch needed).
      const stored = (res as { item?: FeedItem } | undefined)?.item;
      if (stored && stored.id === item.id) patch(item.id, () => stored);
    },
    onError: (e, { item }, ctx) => {
      if (ctx?.prev) qc.setQueryData(["feed"], ctx.prev);
      if (ctx?.prevSelected) setSelectedId(ctx.prevSelected);
      setFailure(e);
      setAnnounce(`That change failed and was undone: ${item.title}`);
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
    { id: "agent", label: "Open agent panel", shortcut: "A", onSelect: () => (setSelectedId(item.id), setAgentOpen(true)), disabledReason: mock && !item.draft ? "No agent draft on this item" : undefined },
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
          <label htmlFor="feed-tag-filter" className="ax-muted">
            Tag
          </label>
          <select id="feed-tag-filter" className="ax-input" value={tagFilter ?? ""} onChange={(e) => setTagFilter(e.target.value || null)} data-testid="feed-tag-filter">
            <option value="">All tags</option>
            {[...new Set([...tagsInView, ...(tagFilter ? [tagFilter] : [])])].sort().map((t) => (
              <option key={t} value={t}>
                #{t}
              </option>
            ))}
          </select>
        </div>
      </div>
      <div id="feed-panel" role="tabpanel" aria-labelledby={`tab-${tab}`} className="ax-triage__panel">
        {failure ? <Problem error={failure} what="Feed update" /> : null}
        {feed.isLoading ? (
          <p className="ax-muted">Loading feed…</p>
        ) : feed.error ? (
          <Problem error={feed.error} what="Feed" />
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
                    localOnly={!mock}
                  />
                  {agentOpen && <AgentPanel item={selected} mock={mock} onClose={() => setAgentOpen(false)} />}
                </div>
              ) : (
                <div className="ax-reading ax-reading--empty">
                  <p className="ax-muted">Select an item with <kbd className="ax-kbd">j</kbd> <kbd className="ax-kbd">k</kbd> or a click to read it here.</p>
                </div>
              )
            }
          />
        )}
      </div>
      {selected && mobileDetail && (
        <div className="ax-itembar" role="toolbar" aria-label="Selected item actions" data-testid="item-bar">
          <button type="button" className="ax-itembar__btn" onClick={() => done(selected)}>
            <Icon name="check" /> Done
          </button>
          <button type="button" className="ax-itembar__btn" onClick={() => remind(selected)}>
            <Icon name="clock" /> Remind
          </button>
          <button type="button" className="ax-itembar__btn" onClick={() => setAgentOpen((o) => !o)} aria-pressed={agentOpen}>
            <Icon name="spark" /> Agent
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
            <Icon name="more" /> More
          </button>
        </div>
      )}
      <p className="ax-keyhints" aria-hidden="true">
        <span><kbd className="ax-kbd">j</kbd><kbd className="ax-kbd">k</kbd> move</span>
        <span><kbd className="ax-kbd">e</kbd> done</span>
        <span><kbd className="ax-kbd">h</kbd> remind</span>
        <span><kbd className="ax-kbd">a</kbd> agent</span>
        <span><kbd className="ax-kbd">c</kbd> note</span>
      </p>
      <p className="ax-visually-hidden" role="status" aria-live="polite" data-testid="feed-status">
        {announce}
      </p>
      {menu.element}
    </div>
  );
}
