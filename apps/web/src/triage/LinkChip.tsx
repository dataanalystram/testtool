import { useId } from "react";
import { Link } from "react-router";
import type { LinkRef } from "@/api/views";
import { displayName } from "@/live/format";
import { linkRoute } from "./feedLogic";

const KIND_LABEL: Record<LinkRef["kind"], string> = { entity: "Entity", document: "Document", evidence: "Evidence", outcome: "Outcome" };

/** An @-link to any object (entity, document, evidence, outcome) with a live preview on hover or focus. */
export function LinkChip({ link }: { link: LinkRef }) {
  const tip = useId();
  return (
    <span className={`ax-link ax-link--${link.kind}`}>
      <Link to={linkRoute(link)} aria-describedby={tip} className="ax-link__a">
        @{displayName(link.label)}
      </Link>
      <span role="tooltip" id={tip} className="ax-link__preview">
        <strong>{KIND_LABEL[link.kind]}</strong> {displayName(link.preview)}
      </span>
    </span>
  );
}
