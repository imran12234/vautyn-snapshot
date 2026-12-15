import {
  FormEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  EventReadError,
  fetchEventFindings,
  fetchSessionEvents,
  SessionReadError,
  INVALID_RESPONSE,
} from "./api";
import { hostedRuntime } from "./config";
import { DEMOS, findDemo, liveSessionNote, sourceLabel } from "./demos";
import { CopyButton } from "./CopyButton";
import { BrandMark } from "./BrandMark";
import {
  completeInvestigatorSignIn,
  investigatorAuthorizeRedirect,
  investigatorLogoutRedirect,
  investigatorSignedIn,
} from "./investigatorAuth";
import {
  investigationPath,
  parseInvestigationSearch,
  type InvestigationSelection,
} from "./investigationLocation";
import { SessionOverview } from "./SessionOverview";
import { PolicyEvaluation, Timeline } from "./Timeline";
import type { EventFindingsResponse, TimelineItem } from "./types";
import { Button } from "./components/ui/button";
import { HowToRead } from "./HowToRead";
import { RefreshCw, Search, LockKeyhole, LoaderCircle } from "lucide-react";
import "./App.css";

function isAbortError(cause: unknown): boolean {
  return cause instanceof Error && cause.name === "AbortError";
}

function pushSelection(selection: InvestigationSelection): void {
  const next = investigationPath(selection);
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.pushState({}, "", next);
  }
}

export default function App() {
  const [sessionId, setSessionId] = useState("");
  const [eventId, setEventId] = useState("");
  const [loadedSessionId, setLoadedSessionId] = useState<string | null>(null);
  const [loadedEventId, setLoadedEventId] = useState<string | null>(null);
  const [eventResult, setEventResult] = useState<EventFindingsResponse | null>(
    null,
  );
  const [items, setItems] = useState<TimelineItem[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [truncatedScan, setTruncatedScan] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [authState, setAuthState] = useState<
    "local" | "loading" | "signed_out" | "signed_in"
  >(() => (hostedRuntime() ? "loading" : "local"));
  const requestGeneration = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const restoredLocation = useRef(false);

  const clearSelection = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    requestGeneration.current += 1;
    setSessionId("");
    setEventId("");
    setLoadedSessionId(null);
    setLoadedEventId(null);
    setEventResult(null);
    setItems([]);
    setStatus(null);
    setCursor(null);
    setTruncatedScan(false);
    setLoading(false);
    setError(null);
  }, []);

  const loadSession = useCallback(
    async (
      targetSession: string,
      nextCursor: string | null,
      append: boolean,
      navigate: boolean,
    ) => {
      if (navigate && !append) {
        pushSelection({ kind: "session", id: targetSession });
      }
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const generation = ++requestGeneration.current;

      setLoading(true);
      setError(null);
      if (!append) {
        setSessionId(targetSession);
        setLoadedSessionId(targetSession);
        setLoadedEventId(null);
        setEventResult(null);
        setItems([]);
        setStatus(null);
        setCursor(null);
        setTruncatedScan(false);
      }
      try {
        const payload = await fetchSessionEvents(
          targetSession,
          nextCursor,
          controller.signal,
        );
        if (generation !== requestGeneration.current) {
          return;
        }
        setStatus(payload.processing_status);
        setCursor(payload.next_cursor);
        setTruncatedScan(payload.truncated_scan);
        setItems((current) =>
          append ? [...current, ...payload.items] : payload.items,
        );
      } catch (cause) {
        if (generation !== requestGeneration.current || isAbortError(cause)) {
          return;
        }
        const message =
          cause instanceof SessionReadError
            ? cause.message
            : "Session read failed.";
        setError(message);
        if (
          !append ||
          (cause instanceof SessionReadError &&
            cause.message === INVALID_RESPONSE)
        ) {
          setItems([]);
          setStatus(null);
          setCursor(null);
          setTruncatedScan(false);
        }
      } finally {
        if (generation === requestGeneration.current) {
          setLoading(false);
        }
      }
    },
    [],
  );

  const loadEvent = useCallback(
    async (targetEvent: string, navigate: boolean) => {
      if (navigate) {
        pushSelection({ kind: "event", id: targetEvent });
      }
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      const generation = ++requestGeneration.current;

      setLoading(true);
      setError(null);
      setEventId(targetEvent);
      setLoadedEventId(targetEvent);
      setEventResult(null);
      setLoadedSessionId(null);
      setItems([]);
      setStatus(null);
      setCursor(null);
      setTruncatedScan(false);
      try {
        const payload = await fetchEventFindings(
          targetEvent,
          controller.signal,
        );
        if (generation !== requestGeneration.current) {
          return;
        }
        setEventResult(payload);
      } catch (cause) {
        if (generation !== requestGeneration.current || isAbortError(cause)) {
          return;
        }
        setError(
          cause instanceof EventReadError
            ? cause.message
            : "Event finding read failed.",
        );
      } finally {
        if (generation === requestGeneration.current) {
          setLoading(false);
        }
      }
    },
    [],
  );

  const restoreCurrentLocation = useCallback(() => {
    const parsed = parseInvestigationSearch(window.location.search);
    if (parsed.error) {
      clearSelection();
      setError(parsed.error);
      return;
    }
    if (!parsed.selection) {
      clearSelection();
      return;
    }
    if (parsed.selection.kind === "session") {
      void loadSession(parsed.selection.id, null, false, false);
    } else {
      void loadEvent(parsed.selection.id, false);
    }
  }, [clearSelection, loadEvent, loadSession]);

  useEffect(() => {
    if (!hostedRuntime()) {
      return;
    }
    void completeInvestigatorSignIn()
      .then((signedIn) => {
        setAuthState(
          signedIn || investigatorSignedIn() ? "signed_in" : "signed_out",
        );
      })
      .catch((cause) => {
        setAuthState("signed_out");
        setError(
          cause instanceof Error
            ? cause.message
            : "Investigator sign-in failed.",
        );
      });
  }, []);

  useEffect(() => {
    if (
      restoredLocation.current ||
      (authState !== "local" && authState !== "signed_in")
    ) {
      return;
    }
    restoredLocation.current = true;
    restoreCurrentLocation();
  }, [authState, restoreCurrentLocation]);

  useEffect(() => {
    if (authState !== "local" && authState !== "signed_in") {
      return;
    }
    const restore = () => restoreCurrentLocation();
    window.addEventListener("popstate", restore);
    return () => window.removeEventListener("popstate", restore);
  }, [authState, restoreCurrentLocation]);

  useEffect(() => () => abortRef.current?.abort(), []);

  const demo = useMemo(() => findDemo(loadedSessionId), [loadedSessionId]);

  function onSessionSubmit(event: FormEvent) {
    event.preventDefault();
    const next = sessionId.trim();
    if (!next) {
      setError("Enter a session ID.");
      return;
    }
    const parsed = parseInvestigationSearch(
      new URLSearchParams({ session: next }).toString(),
    );
    if (parsed.error) {
      setError(parsed.error);
      return;
    }
    void loadSession(next, null, false, true);
  }

  function onEventSubmit(event: FormEvent) {
    event.preventDefault();
    const next = eventId.trim();
    if (!next) {
      setError("Enter a CloudTrail event ID.");
      return;
    }
    const parsed = parseInvestigationSearch(
      new URLSearchParams({ event: next }).toString(),
    );
    if (parsed.error) {
      setError(parsed.error);
      return;
    }
    void loadEvent(next, true);
  }

  const showTimeline =
    status === "terminal" || status === "pending" || status === "empty";
  const hosted = authState === "signed_in";
  const linkedSessionId =
    eventResult?.session_link.status === "linked"
      ? eventResult.session_link.session_id
      : null;

  const visibleDemos = DEMOS.filter((item) =>
    hosted ? item.group !== "secondary" : item.group !== "recorded",
  );
  const provenanceTestId =
    demo?.id === "positive"
      ? "live-positive-note"
      : demo?.id === "live_ambiguous"
        ? "live-ambiguity-note"
        : demo?.id === "delayed"
          ? "synthetic-note"
          : demo?.id === "ambiguous"
            ? "local-ambiguity-note"
            : demo?.source === "local_test"
              ? "local-policy-note"
              : undefined;

  const deniedRecordLoaded =
    !loading &&
    !error &&
    showTimeline &&
    demo?.id === "denied" &&
    items.some(
      (item) =>
        item.kind === "correlation" &&
        item.attribution.status === "no_match" &&
        item.attribution.candidates.some(
          (candidate) =>
            !candidate.eligible &&
            candidate.eligibility_reason === "event_resource_unavailable",
        ),
    );

  return (
    <main className="investigator-main">
      <a className="skip-link" href="#investigation-results">
        Skip to investigation results
      </a>
      <header className="page-header">
        <div className="investigator-brand">
          <BrandMark />
          <span>
            vautyn<span className="brand-period">.</span>
          </span>
          <span className="investigator-label">
            <LockKeyhole size={12} aria-hidden="true" /> INVESTIGATOR · READ
            ONLY
          </span>
        </div>
        <div className="title-row">
          <h1>Investigation</h1>
          {hosted ? (
            <Button
              variant="ghost"
              onClick={() => investigatorLogoutRedirect()}
            >
              Sign out
            </Button>
          ) : null}
        </div>
      </header>
      {authState === "loading" ? (
        <p data-testid="auth-loading" role="status">
          Checking investigator sign-in…
        </p>
      ) : null}
      {authState === "signed_out" ? (
        <section className="auth-gate" data-testid="investigator-signin">
          <h2>Investigator sign-in</h2>
          <p>
            Sign in to load a session or event. Knowing an identifier does not
            grant access.
          </p>
          <Button onClick={() => void investigatorAuthorizeRedirect()}>
            Sign in as investigator
          </Button>
        </section>
      ) : null}
      {authState === "local" || authState === "signed_in" ? (
        <>
          <div className="investigation-toolbar">
            <label className="demo-picker">
              Example session
              <select
                aria-label="Example session"
                value={demo?.sessionId || ""}
                onChange={(event) => {
                  if (event.target.value)
                    void loadSession(event.target.value, null, false, true);
                }}
              >
                <option value="">Select an example…</option>
                {visibleDemos.map((item) => (
                  <option value={item.sessionId} key={item.id}>
                    {item.title}
                  </option>
                ))}
              </select>
            </label>
            <Button
              variant="outline"
              aria-label={loadedEventId ? "Refresh event" : "Refresh session"}
              disabled={(!loadedSessionId && !loadedEventId) || loading}
              onClick={() => {
                if (loadedEventId) void loadEvent(loadedEventId, false);
                else if (loadedSessionId)
                  void loadSession(loadedSessionId, null, false, false);
              }}
            >
              <RefreshCw size={16} aria-hidden="true" />
              <span>Refresh</span>
            </Button>
          </div>
          <details className="lookup-panel">
            <summary>
              <Search size={14} aria-hidden="true" />
              Find a session or event
            </summary>
            <div className="lookup-grid">
              <form
                onSubmit={onSessionSubmit}
                className="controls"
                aria-label="Session lookup"
              >
                <label>
                  Session ID
                  <input
                    value={sessionId}
                    onChange={(event) => setSessionId(event.target.value)}
                    aria-label="Session ID"
                    autoComplete="off"
                    spellCheck={false}
                  />
                </label>
                <Button type="submit" disabled={loading}>
                  Load session
                </Button>
              </form>
              <form
                onSubmit={onEventSubmit}
                className="controls"
                aria-label="Event lookup"
              >
                <label>
                  CloudTrail event ID
                  <input
                    value={eventId}
                    onChange={(event) => setEventId(event.target.value)}
                    aria-label="CloudTrail event ID"
                    autoComplete="off"
                    spellCheck={false}
                  />
                </label>
                <Button type="submit" disabled={loading}>
                  Load event
                </Button>
              </form>
            </div>
            <p className="note">
              Event lookup starts from stored policy findings. Events processed
              while policy processing was disabled cannot be found by event ID.
              A finding without SourceIdentity reports “no session identity
              recorded” and has no session link. IDs are query identifiers, not
              authorization.
            </p>
            {hosted ? (
              <p className="note">
                Examples load existing stored records; they do not run tests.
              </p>
            ) : null}
          </details>
          <section
            id="investigation-results"
            tabIndex={-1}
            aria-label="Investigation results"
            aria-busy={loading}
          >
            {loading ? (
              <p
                className="loading-state"
                data-testid="loading"
                role="status"
                aria-live="polite"
              >
                <LoaderCircle size={18} aria-hidden="true" />
                {loadedEventId ? "Loading event findings…" : "Loading session…"}
              </p>
            ) : null}
            {error ? (
              <p className="error" data-testid="error" role="alert">
                {error}
              </p>
            ) : null}
            {!loading && !error && !status && !eventResult ? (
              <div className="empty-state" data-testid="empty-start">
                <h2>Start with an AWS event</h2>
                <p>
                  Select an example, or find a session or event by ID, to
                  compare agent telemetry with independently recorded evidence.
                </p>
              </div>
            ) : null}
            {status === "pending" ? (
              <p className="banner" data-testid="pending" role="status">
                Pending processing: this session has telemetry and no terminal
                correlation yet.
              </p>
            ) : null}
            {truncatedScan ? (
              <p className="warning" data-testid="truncated-scan" role="alert">
                Incomplete timeline: the session scan was truncated. These
                results are partial and must not be treated as a complete
                session history.
              </p>
            ) : null}
            {loadedSessionId && showTimeline ? (
              <section className="session-header" data-testid="session-header">
                <div>
                  <h2>{demo?.title || "Session"}</h2>
                  <details className="session-identity">
                    <summary>Session identifier</summary>
                    <p className="identity">
                      <code data-testid="loaded-session-id">
                        {loadedSessionId}
                      </code>
                      <CopyButton value={loadedSessionId} label="session ID" />
                    </p>
                  </details>
                </div>
                <p className="source-label" data-testid="record-source-label">
                  <span data-testid={provenanceTestId}>
                    {demo ? (
                      <>
                        {authState === "local" ? "Local fixture · " : ""}
                        {demo.id === "ambiguous"
                          ? "Local test data only. This is not the live competing-call session."
                          : demo.source === "local_test"
                            ? "Local test data only. Not a live AWS session."
                            : demo.id === "positive" ||
                                demo.id === "live_ambiguous"
                              ? liveSessionNote(demo.id, hosted)
                              : sourceLabel(demo.source, hosted)}
                      </>
                    ) : (
                      "Arbitrary session lookup. Labels apply only after records load."
                    )}
                  </span>
                </p>
              </section>
            ) : null}
            {showTimeline ? (
              <SessionOverview
                items={items}
                hasMorePages={Boolean(cursor)}
                truncatedScan={truncatedScan}
              />
            ) : null}
            {showTimeline ? <Timeline items={items} /> : null}
            {cursor && loadedSessionId ? (
              <Button
                data-testid="load-more"
                onClick={() =>
                  void loadSession(loadedSessionId, cursor, true, false)
                }
                disabled={loading}
              >
                Load more
              </Button>
            ) : null}
            {eventResult ? (
              <section className="event-summary" data-testid="event-summary">
                <span className="kicker">CloudTrail event</span>
                <h2>Stored policy findings</h2>
                <p className="identity">
                  <code data-testid="loaded-event-id">
                    {eventResult.event_id}
                  </code>
                  <CopyButton value={eventResult.event_id} label="event ID" />
                </p>
                <p className="note">
                  {eventResult.policy_findings.findings.length} findings ·
                  Finding lookup status:{" "}
                  <code>{eventResult.policy_findings.status}</code>
                </p>
                <PolicyEvaluation findings={eventResult.policy_findings} />
                {linkedSessionId ? (
                  <Button
                    variant="outline"
                    onClick={() =>
                      void loadSession(linkedSessionId, null, false, true)
                    }
                  >
                    Open linked session
                  </Button>
                ) : (
                  <p className="banner" data-testid="event-session-link-status">
                    {eventResult.session_link.message}
                  </p>
                )}
                <p className="note">{eventResult.coverage.message}</p>
              </section>
            ) : null}
          </section>
          {deniedRecordLoaded ? (
            <p className="banner" data-testid="denied-unresolved" role="status">
              AWS omitted requestParameters for this denied call, so there is no
              target to compare. This is not a pass or a blocked attack.
            </p>
          ) : null}
          {!loading && !error && showTimeline && demo?.provenanceNote ? (
            <p className="banner" data-testid="acceptance-provenance">
              {demo.provenanceNote} Historical context only; the records above
              determine what is available now.
            </p>
          ) : null}
          <HowToRead />
        </>
      ) : null}
    </main>
  );
}
