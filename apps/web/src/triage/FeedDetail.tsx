import { Button, Icon, TagList } from "@axiom/ui";
import { useId, useState, type Ref } from "react";
import type { FeedItem, LinkRef, NoteVisibility } from "@/api/views";
import { IdsInText, LabelBadge, Markings, When } from "@/live/common";
import { displayName, displaySummary } from "@/live/format";
import { splitMentions } from "./feedLogic";
import { KIND_LABEL } from "./FeedList";
import { LinkChip } from "./LinkChip";
import { MentionInput } from "./MentionInput";

/** A tag on the item: the server's own feed tags and people's tags alike; only the caller's own can be removed. */
export interface DetailTag {
  tag: string;
  removable: boolean;
}

/** A note as the reading pane shows it. */
export interface DetailNote {
  key: string;
  text: string;
  links: LinkRef[];
  /** The author's subject id; ignored when `byMe`. */
  author: string;
  byMe: boolean;
  /** Null in the mock session (nothing is stored, so nobody else can read it). */
  visibility: NoteVisibility | null;
  createdAt: string | null;
  /** Mentions the reader may not see (their label is already replaced in `text` by the API). */
  hiddenLinks: number;
}

export interface NewNote {
  text: string;
  links: LinkRef[];
  visibility: NoteVisibility;
}

export interface FeedDetailProps {
  item: FeedItem;
  linkables: LinkRef[];
  tags: DetailTag[];
  notes: DetailNote[];
  onAddNote: (n: NewNote) => void;
  onAddTag: (tag: string) => void;
  onRemoveTag: (tag: string) => void;
  onDone: () => void;
  onRemind: () => void;
  onAgent: () => void;
  agentOpen: boolean;
  onBack: () => void;
  noteRef: Ref<HTMLInputElement>;
  /** Dev-only mock session: tags and notes stay in this tab and are never sent anywhere (said on screen). */
  mockSession?: boolean;
  /** A tag or note write is in flight. */
  saving?: boolean;
}

/** Tag text the API accepts: `^[a-z0-9][a-z0-9_-]{0,63}$`. */
export function normaliseTag(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[-_]+/, "")
    .slice(0, 64)
    .replace(/[-_]+$/, "");
}

const VISIBILITY_TEXT: Record<NoteVisibility, string> = { private: "Only me", tenant: "Everyone who can see this item" };

/** Reading pane: the selected record with its @-links, unified tags, notes and the agent hand-off. */
export function FeedDetail({ item, linkables, tags, notes, onAddNote, onAddTag, onRemoveTag, onDone, onRemind, onAgent, agentOpen, onBack, noteRef, mockSession = false, saving = false }: FeedDetailProps) {
  const tagId = useId();
  const [tag, setTag] = useState("");
  const [visibility, setVisibility] = useState<NoteVisibility>("private");
  const removable = new Set(tags.filter((t) => t.removable).map((t) => t.tag));
  const addTag = () => {
    const t = normaliseTag(tag);
    if (t) onAddTag(t);
    setTag("");
  };
  return (
    <article className="ax-detail" aria-labelledby="detail-title" data-testid="feed-detail" data-id={item.id}>
      <Button variant="ghost" size="sm" className="ax-detail__back" onClick={onBack}>
        <Icon name="back" /> Back to feed
      </Button>
      <header className="ax-detail__head">
        <div className="ax-detail__kicker">
          <span className={`ax-kind ax-kind--${item.kind}`} aria-hidden="true" />
          <span className={`ax-row__kindtxt ax-row__kindtxt--${item.kind}`}>{KIND_LABEL[item.kind]}</span>
          <span className="ax-muted">{item.signal ? "Signal" : "Noise"}</span>
          {item.label && <LabelBadge label={item.label} />}
        </div>
        <h2 id="detail-title" className="ax-detail__title">
          {displayName(item.title)}
        </h2>
        <p className="ax-muted ax-detail__meta">
          <span>{item.source}</span>
          <When iso={item.created_at} />
        </p>
      </header>
      <div className="ax-detail__toolbar" role="toolbar" aria-label="Item actions">
        <Button size="sm" onClick={onDone} aria-keyshortcuts="E">
          Done <kbd className="ax-kbd">E</kbd>
        </Button>
        <Button size="sm" onClick={onRemind} aria-keyshortcuts="H">
          Remind <kbd className="ax-kbd">H</kbd>
        </Button>
        <Button size="sm" variant={agentOpen ? "primary" : "secondary"} onClick={onAgent} aria-pressed={agentOpen} aria-keyshortcuts="A">
          Agent <kbd className="ax-kbd">A</kbd>
        </Button>
      </div>
      <p className="ax-detail__summary">{displaySummary(item.summary)}</p>
      {(item.rule || item.markings) && (
        <dl className="ax-dl ax-small" data-testid="feed-why">
          {item.rule && (
            <>
              <dt>Why {item.signal ? "signal" : "noise"}</dt>
              <dd>
                <code data-testid="feed-rule">{item.rule}</code>
                {item.rules_version ? <span className="ax-muted"> server rule, {item.rules_version}</span> : <span className="ax-muted"> server rule</span>}
              </dd>
            </>
          )}
          {item.markings && (
            <>
              <dt>Markings</dt>
              <dd>
                <Markings m={item.markings} />
              </dd>
            </>
          )}
        </dl>
      )}

      {item.links.length > 0 && (
        <section aria-labelledby={`${tagId}-links`} className="ax-detail__section">
          <h3 id={`${tagId}-links`} className="ax-detail__h">
            Linked
          </h3>
          <ul className="ax-detail__links">
            {item.links.map((l) => (
              <li key={`${l.kind}-${l.id}`}>
                <LinkChip link={l} />
              </li>
            ))}
          </ul>
        </section>
      )}

      <section aria-labelledby={`${tagId}-tags`} className="ax-detail__section">
        <h3 id={`${tagId}-tags`} className="ax-detail__h">
          Tags{mockSession && <span className="ax-detail__hnote">Mock session, not saved</span>}
        </h3>
        <TagList tags={tags.map((t) => t.tag)} onRemove={onRemoveTag} canRemove={(t) => removable.has(t)} />
        <div className="ax-detail__addtag">
          <label htmlFor={`${tagId}-in`} className="ax-visually-hidden">
            Add tag
          </label>
          <input
            id={`${tagId}-in`}
            className="ax-input"
            placeholder="Add tag"
            value={tag}
            maxLength={64}
            onChange={(e) => setTag(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                addTag();
              }
            }}
            data-testid="tag-input"
          />
          <Button size="sm" onClick={addTag} disabled={!normaliseTag(tag) || saving}>
            Add
          </Button>
        </div>
      </section>

      <section aria-labelledby={`${tagId}-notes`} className="ax-detail__section">
        <h3 id={`${tagId}-notes`} className="ax-detail__h">
          Notes{mockSession && <span className="ax-detail__hnote">Mock session, not saved</span>}
        </h3>
        {notes.length > 0 && (
          <ul className="ax-notes" data-testid="notes">
            {notes.map((n) => (
              <li key={n.key} className="ax-note" data-testid="note" data-visibility={n.visibility ?? "local"}>
                <p className="ax-note__body">
                  {splitMentions(n.text, n.links).map((seg, j) => (typeof seg === "string" ? <span key={j}>{seg}</span> : <LinkChip key={j} link={seg} />))}
                </p>
                <p className="ax-note__meta">
                  <span className="ax-note__who" data-testid="note-author">
                    {n.byMe ? "You" : <IdsInText text={n.author} />}
                  </span>
                  {n.visibility && <span data-testid="note-visibility">{VISIBILITY_TEXT[n.visibility]}</span>}
                  {n.createdAt && <When iso={n.createdAt} />}
                  {n.hiddenLinks > 0 && <span>{n.hiddenLinks === 1 ? "One linked item is hidden from you" : `${n.hiddenLinks} linked items are hidden from you`}</span>}
                </p>
              </li>
            ))}
          </ul>
        )}
        {!mockSession && (
          <div className="ax-note__vis">
            <label htmlFor={`${tagId}-vis`} className="ax-label">
              Who can read it
            </label>
            <select id={`${tagId}-vis`} className="ax-input" value={visibility} onChange={(e) => setVisibility(e.target.value as NoteVisibility)} data-testid="note-visibility-select">
              <option value="private">{VISIBILITY_TEXT.private}</option>
              <option value="tenant">{VISIBILITY_TEXT.tenant}</option>
            </select>
          </div>
        )}
        <MentionInput
          label="Add a note"
          linkables={linkables}
          onSubmit={(text, links) => onAddNote({ text, links, visibility })}
          inputRef={noteRef}
        />
      </section>
    </article>
  );
}
