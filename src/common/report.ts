/** A single finding emitted by any lumen stage. */
export interface Finding {
  /** Stage that produced it: context | defuse | detect | map | evade | gate. */
  stage: "context" | "defuse" | "detect" | "map" | "evade" | "gate";
  /** Severity for triage. */
  severity: "info" | "low" | "medium" | "high";
  /** Short machine-readable code, e.g. "wasm.export-decoy". */
  code: string;
  /** Human-readable summary. */
  message: string;
  /** Optional byte offset / location. */
  location?: string;
  /** Optional structured payload. */
  detail?: unknown;
}

/** Aggregated report for one artifact. */
export interface Report {
  artifact: string;
  format: string;
  findings: Finding[];
  /** Bytes before defusing. */
  bytesIn: number;
  /** Bytes after defusing (equal if no defuser ran). */
  bytesOut: number;
  /** Estimated token amplification removed (heuristic). */
  tokensSaved: number;
  /** Whether the artifact is now under typical REA budget ceilings. */
  underBudget: boolean;
}

export function emptyReport(artifact: string, format: string, bytes: number): Report {
  return {
    artifact,
    format,
    findings: [],
    bytesIn: bytes,
    bytesOut: bytes,
    tokensSaved: 0,
    underBudget: true,
  };
}

/** Rough bytes -> tokens estimate (≈4 bytes/token for source, 2 for binary). */
export function estTokens(bytes: number, binary = false): number {
  return Math.ceil(bytes / (binary ? 2 : 4));
}
