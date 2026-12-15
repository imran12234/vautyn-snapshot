import { countOutcomes, isPartialOverview, noMatchNotes } from "./overview";
import type { TimelineItem } from "./types";

export function SessionOverview({
  items,
  hasMorePages,
  truncatedScan,
}: {
  items: TimelineItem[];
  hasMorePages: boolean;
  truncatedScan: boolean;
}) {
  const counts = countOutcomes(items);
  const partial = isPartialOverview({ hasMorePages, truncatedScan });
  const notes = noMatchNotes(items);
  const loadedCorrelations = counts.match + counts.ambiguous + counts.noMatch;

  return (
    <section
      className="overview"
      data-testid="session-overview"
      aria-labelledby="overview-heading"
    >
      <div className="overview-header">
        <h2 id="overview-heading">Loaded records</h2>
        {partial ? (
          <p className="overview-partial" data-testid="overview-partial">
            Partial overview. Additional pages remain, or the session scan was
            truncated. Counts reflect loaded records only and are not a
            session-level verdict.
          </p>
        ) : (
          <span className="overview-scope">Loaded page only</span>
        )}
      </div>
      <ul className="overview-counts">
        <li>
          <span className="count-value">{counts.match}</span>
          <span className="count-label">Matched</span>
        </li>
        <li>
          <span className="count-value">{counts.ambiguous}</span>
          <span className="count-label">Ambiguous</span>
        </li>
        <li>
          <span className="count-value">{counts.noMatch}</span>
          <span className="count-label">No match</span>
        </li>
      </ul>
      {loadedCorrelations === 0 ? (
        <p data-testid="overview-empty-correlations">
          No terminal attribution records are in the loaded page.
        </p>
      ) : null}
      {notes.length > 0 ? (
        <ul className="overview-notes" data-testid="no-match-notes">
          {notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
