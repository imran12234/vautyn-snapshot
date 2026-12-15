import { EvidenceScene } from "./EvidenceScene";
import type { TimedScene } from "../schema";
// Independently registered composition; replace its script key for v0.3.
export function Ambiguity({ scene }: { scene: TimedScene }) {
  return <EvidenceScene scene={scene} />;
}
