import { loadFixture } from "../fixtures";
import catalog from "../../../tests/fixtures/session_read/catalog.json";
import type { SessionEventsResponse } from "../../../web/src/types";

// Film-only module replacement. The real App's state and event handlers stay
// intact; its read transport is replaced with these local immutable fixtures.
export class SessionReadError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}
export class EventReadError extends SessionReadError {}
export async function fetchSessionEvents(
  id: string,
  _cursor?: string | null,
  signal?: AbortSignal,
): Promise<SessionEventsResponse> {
  if (signal?.aborted) throw new DOMException("Aborted", "AbortError");
  const demo = catalog.demos.find((entry) => entry.session_id === id);
  if (!demo) throw new SessionReadError(404, "Fixture unavailable");
  const data = loadFixture(demo.id);
  return {
    session_id: id,
    aws_account: catalog.aws_account,
    found: true,
    processing_status: "terminal",
    numeric_representation: "decimal strings",
    items: [...data.spans, ...data.correlations],
    next_cursor: null,
    truncated_scan: false,
  };
}
export async function fetchEventFindings(): Promise<never> {
  throw new EventReadError(404, "The film uses session fixtures only.");
}
