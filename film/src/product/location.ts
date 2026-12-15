export type InvestigationSelection = { kind: "session" | "event"; id: string };
// A film selection must not navigate Remotion Studio or alter its query string.
export function investigationPath() {
  return window.location.pathname + window.location.search;
}
export function parseInvestigationSearch() {
  return { selection: null as InvestigationSelection | null, error: null };
}
