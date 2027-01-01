import { Button, Icon, TagList } from "@axiom/ui";
import { useId, useState, type Ref } from "react";
import type { FeedItem, LinkRef } from "@/api/views";
import { LabelBadge, Markings, When } from "@/live/common";
import { displayName, displaySummary } from "@/live/format";
import { splitMentions } from "./feedLogic";
import { KIND_LABEL } from "./FeedList";
import { LinkChip } from "./LinkChip";
import { MentionInput } from "./MentionInput";

export interface Note {
  text: string;
  links: LinkRef[];
}

export interface FeedDetailProps {
  item: FeedItem;
  linkables: LinkRef[];
  notes: Note[];
  onAddNote: (n: Note) => void;
  onAddTag: (tag: string) => void;
  onRemoveTag: (tag: string) => void;
  onDone: () => void;
  onRemind: () => void;
  onAgent: () => void;
  agentOpen: boolean;
  onBack: () => void;
  noteRef: Ref<HTMLInputElement>;
  /** Real mode: tags and notes have no API yet, so they stay in this browser session only (said on screen). */
  localOnly?: boolean;
}

/** Reading pane: the selected record with its @-links, unified tags, notes and the agent hand-off. */
export function FeedDetail({ item, linkables, notes, onAddNote, onAddTag, onRemoveTag, onDone, onRemind, onAgent, agentOpen, onBack, noteRef, localOnly = false }: FeedDetailProps) {
  const tagId = useId();
  const [tag, setTag] = useState("");
  const addTag = () => {
    const t = tag.trim().toLowerCase().replace(/[^a-z0-9-]/g, "-");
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
          Tags{localOnly && <span className="ax-detail__hnote">Saved in this browser only</span>}
        </h3>
        <TagList tags={item.tags} onRemove={onRemoveTag} />
        
        <div className="ax-detail__addtag">
          <label htmlFor={`${tagId}-in`} className="ax-visually-hidden">
            Add tag
          </label>
          <input
            id={`${tagId}-in`}
            className="ax-input"
            placeholder="Add tag"
            value={tag}
            onChange={(e) => setTag(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                addTag();
              }
            }}
          />
          <Button size="sm" onClick={addTag} disabled={!tag.trim()}>
            Add
          </Button>
        </div>
      </section>

      <section aria-labelledby={`${tagId}-notes`} className="ax-detail__section">
        <h3 id={`${tagId}-notes`} className="ax-detail__h">
          Notes{localOnly && <span className="ax-detail__hnote">Saved in this browser only</span>}
        </h3>
        {notes.length > 0 && (
          <ul className="ax-notes" data-testid="notes">
            {notes.map((n, i) => (
              <li key={i} className="ax-note">
                {splitMentions(n.text, n.links).map((seg, j) => (typeof seg === "string" ? <span key={j}>{seg}</span> : <LinkChip key={j} link={seg} />))}
              </li>
            ))}
          </ul>
        )}
        
        <MentionInput label="Add a note" linkables={linkables} onSubmit={(text, links) => onAddNote({ text, links })} inputRef={noteRef} />
      </section>
    </article>
  );
}
