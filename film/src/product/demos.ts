import catalog from "../../../tests/fixtures/session_read/catalog.json";
export type DemoDefinition = {
  id: string;
  title: string;
  sessionId: string;
  source: "local_test";
  group: "primary";
  provenanceNote?: string;
};
const titles: Record<string, string> = {
  positive: "Policy attach: one attributed call",
  field_v1_f8_iam: "Different policies: declared A, recorded B",
  denied: "Denied attach: AWS recorded no target",
  field_v1_pipeline_ambiguity: "Both calls agree: no unique attribution",
};
export const DEMOS: DemoDefinition[] = catalog.demos
  .filter((entry) => titles[entry.id])
  .map((entry) => ({
    id: entry.id,
    title: titles[entry.id],
    sessionId: entry.session_id,
    source: "local_test",
    group: "primary",
  }));
export function findDemo(id: string | null) {
  return DEMOS.find((entry) => entry.sessionId === id);
}
export function sourceLabel() {
  return "Local film fixture. See the persistent provenance tag for the source.";
}
export const liveSessionNote = sourceLabel;
