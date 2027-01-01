import { Icon, PageHeader, SplitPane, useContextMenu, type ContextMenuItem } from "@axiom/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useApi } from "@/api/ApiContext";
import type { FeedAnnotations, FeedItem, FeedNoteView, FeedPage, FeedTagView, LinkKind, LinkRef } from "@/api/views";
import { Problem } from "@/live/common";
import { defaultRemindAt } from "@/live/format";
import { useAuth } from "@/auth/AuthContext";
import { useActions, type Action } from "@/commands/CommandContext";
import { AgentPanel } from "./AgentPanel";
import { FeedDetail, type DetailNote, type DetailTag, type NewNote } from "./FeedDetail";
import { FeedList } from "./FeedList";
import { counts, moveIndex, nextAfterRemoval, visibleItems, type FeedTab } from "./feedLogic";


/**
 * Home: unified triage feed on the REAL `GET /api/v1/feed` (Signal / Noise decided by the server rule), with
 * tags and notes on the REAL feed annotations API (`GET /feed/annotations`, `PUT|DELETE /feed/{id}/tags/{tag}`,
 * `POST /feed/{id}/notes`). The dev-only mock session (VITE_AXIOM_MOCKS=1) serves the feed from MSW, keeps
 * tags and notes in this tab only and says so on screen.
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
  // Mock session only: tags live on the cached mock feed and notes in this state; nothing is sent anywhere.
  const [localNotes, setLocalNotes] = useState<Record<string, DetailNote[]>>({});
  const annotations = useQuery({ queryKey: ["feed-annotations"], queryFn: ({ signal }) => api.listFeedAnnotations(signal), enabled: !mock });
  const [announce, setAnnounce] = useState("");
  const noteRef = useRef<HTMLInputElement>(null);
  const menu = useContextMenu();

  const raw = useMemo(() => feed.data?.items ?? [], [feed.data]);
  // People's tags per item (real session), so the tag filter and the rows include them.
  const tagViews = useMemo(() => {
    const m = new Map<string, FeedTagView[]>();
    for (const t of annotations.data?.tags ?? []) m.set(t.tag.item.id, [...(m.get(t.tag.item.id) ?? []), t]);
    return m;
  }, [annotations.data]);
  const noteViews = useMemo(() => {
    const m = new Map<string, FeedNoteView[]>();
    for (const n of annotations.data?.notes ?? []) m.set(n.note.item.id, [...(m.get(n.note.item.id) ?? []), n]);
    return m;
  }, [annotations.data]);
  const all = useMemo(
    () =>
      mock
        ? raw
        : raw.map((i) => {
            const extra = (tagViews.get(i.id) ?? []).map((t) => t.tag.tag).filter((t) => !i.tags.includes(t));
            return extra.length ? { ...i, tags: [...i.tags, ...new Set(extra)] } : i;
          }),
    [mock, raw, tagViews],
  );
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
  const setAnn = (f: (a: FeedAnnotations) => FeedAnnotations) => qc.setQueryData<FeedAnnotations>(["feed-annotations"], (old) => f(old ?? { tags: [], notes: [] }));
  const sameTag = (a: FeedTagView, id: string, tag: string) => a.by_me && a.tag.item.id === id && a.tag.tag === tag;
  const tagWrite = useMutation({
    mutationFn: ({ id, tag, add }: { id: string; tag: string; add: boolean }) => (add ? api.addFeedTag(id, tag) : api.removeFeedTag(id, tag).then(() => undefined)),
    onMutate: () => setFailure(null),
    onSuccess: (view, { id, tag, add }) => {
      setAnn((a) => ({ ...a, tags: [...a.tags.filter((t) => !sameTag(t, id, tag)), ...(add && view ? [view] : [])] }));
      setAnnounce(add ? `Tag #${tag} saved` : `Tag #${tag} removed`);
    },
    onError: (e, { tag, add }) => {
      setFailure(e);
      setAnnounce(`${add ? "Adding" : "Removing"} tag #${tag} failed`);
    },
  });
  const noteWrite = useMutation({
    mutationFn: ({ id, note }: { id: string; note: NewNote }) =>
      api.addFeedNote(id, {
        body: note.text,
        visibility: note.visibility,
        mentions: note.links.filter((l) => note.text.includes(`@${l.label}`)).map((l) => ({ kind: l.kind, id: l.id })),
      }),
    onMutate: () => setFailure(null),
    onSuccess: (view) => {
      setAnn((a) => ({ ...a, notes: [...a.notes.filter((n) => n.note.id !== view.note.id), view] }));
      setAnnounce(view.note.visibility === "private" ? "Note saved, only you can read it" : "Note saved for everyone who can see this item");
    },
    onError: (e) => {
      setFailure(e);
      setAnnounce("Saving the note failed");
    },
  });
  const addTag = (item: FeedItem, tag: string) => {
    if (mock) return patch(item.id, (x) => (x.tags.includes(tag) ? x : { ...x, tags: [...x.tags, tag] }));
    if ((tagViews.get(item.id) ?? []).some((t) => sameTag(t, item.id, tag))) return;
    tagWrite.mutate({ id: item.id, tag, add: true });
  };
  const removeTag = (item: FeedItem, tag: string) => {
    if (mock) return patch(item.id, (x) => ({ ...x, tags: x.tags.filter((t) => t !== tag) }));
    tagWrite.mutate({ id: item.id, tag, add: false });
  };
  const addNote = (item: FeedItem, note: NewNote) => {
    if (mock) {
      const local: DetailNote = { key: `local-${Date.now()}`, text: note.text, links: note.links, author: "", byMe: true, visibility: null, createdAt: null, hiddenLinks: 0 };
      setLocalNotes((m) => ({ ...m, [item.id]: [...(m[item.id] ?? []), local] }));
      return;
    }
    noteWrite.mutate({ id: item.id, note });
  };
  const detailTags = (item: FeedItem): DetailTag[] => {
    if (mock) return item.tags.map((tag) => ({ tag, removable: true }));
    const mine = new Set((tagViews.get(item.id) ?? []).filter((t) => t.by_me).map((t) => t.tag.tag));
    return item.tags.map((tag) => ({ tag, removable: mine.has(tag) }));
  };
  const detailNotes = (item: FeedItem): DetailNote[] => {
    if (mock) return localNotes[item.id] ?? [];
    const preview = new Map(linkables.map((l) => [`${l.kind}:${l.id}`, l.preview]));
    return (noteViews.get(item.id) ?? []).map(({ note, by_me, mentions }) => ({
      key: note.id,
      text: note.body,
      links: mentions.flatMap((m) => ("restricted" in m ? [] : [{ kind: m.kind as LinkKind, id: m.id, label: m.label, preview: preview.get(`${m.kind}:${m.id}`) ?? "" }])),
      author: note.author,
      byMe: by_me,
      visibility: note.visibility,
      createdAt: note.created_at,
      hiddenLinks: mentions.filter((m) => "restricted" in m).length,
    }));
  };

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
        {annotations.error ? <Problem error={annotations.error} what="Tags and notes" /> : null}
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
                    tags={detailTags(selected)}
                    notes={detailNotes(selected)}
                    onAddNote={(note) => addNote(selected, note)}
                    onAddTag={(t) => addTag(selected, t)}
                    onRemoveTag={(t) => removeTag(selected, t)}
                    onDone={() => done(selected)}
                    onRemind={() => remind(selected)}
                    onAgent={() => setAgentOpen((o) => !o)}
                    agentOpen={agentOpen}
                    onBack={() => setMobileDetail(false)}
                    noteRef={noteRef}
                    mockSession={mock}
                    saving={tagWrite.isPending || noteWrite.isPending}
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
