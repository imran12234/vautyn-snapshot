export type InvestigationSelection =
  | { kind: "session"; id: string }
  | { kind: "event"; id: string };

export type InvestigationLocation = {
  selection: InvestigationSelection | null;
  error: string | null;
};

const SESSION_ID = /^[A-Za-z0-9_+=,.@-]{2,64}$/;
const EVENT_ID = /^[A-Za-z0-9_+=,.@-]{1,128}$/;

export function parseInvestigationSearch(search: string): InvestigationLocation {
  const params = new URLSearchParams(search);
  const sessions = params.getAll("session");
  const events = params.getAll("event");

  if (sessions.length + events.length > 1) {
    return {
      selection: null,
      error: "Use one session or event identifier in the investigation link.",
    };
  }
  if (sessions.length === 1) {
    return SESSION_ID.test(sessions[0])
      ? { selection: { kind: "session", id: sessions[0] }, error: null }
      : { selection: null, error: "The session identifier in this link is invalid." };
  }
  if (events.length === 1) {
    return EVENT_ID.test(events[0])
      ? { selection: { kind: "event", id: events[0] }, error: null }
      : { selection: null, error: "The event identifier in this link is invalid." };
  }
  return { selection: null, error: null };
}

export function investigationPath(
  selection: InvestigationSelection | null,
  pathname = window.location.pathname,
): string {
  if (!selection) {
    return pathname;
  }
  const params = new URLSearchParams({ [selection.kind]: selection.id });
  return `${pathname}?${params.toString()}`;
}

export function parseRememberedInvestigationPath(
  path: string | null,
): InvestigationSelection | null {
  if (!path) {
    return null;
  }
  try {
    const url = new URL(path, window.location.origin);
    if (url.origin !== window.location.origin || url.pathname !== window.location.pathname) {
      return null;
    }
    const parsed = parseInvestigationSearch(url.search);
    return parsed.error ? null : parsed.selection;
  } catch {
    return null;
  }
}
