import type { Finding } from "../common/report.js";

export interface EntanglementReport {
  findings: Finding[];
  /** Located integrity/binding sites. */
  sites: { code: string; location: string; kind: "self-seal" | "scope-fold" | "sidecar"; message: string }[];
}

/**
 * Map BLA "Entangle" sites: SHA-256 self-seal checks, multi-site scope folding,
 * and sibling-artifact sidecar bindings. Tags each as "ignore for understanding"
 * (integrity glue) so the agent doesn't burn tokens reasoning about glue.
 */
export function mapEntanglement(buf: Buffer, filename?: string): EntanglementReport {
  const findings: Finding[] = [];
  const sites: EntanglementReport["sites"] = [];
  const text = buf.subarray(0, Math.min(buf.length, 1 << 20)).toString("latin1");

  // SHA-256 self-seal: crypto.subtle.digest('SHA-256', ...) or createHash('sha256').
  const sealRe = /(?:crypto\.subtle\.digest\s*\(\s*['"]SHA-256['"]|createHash\s*\(\s*['"]sha256['"]|sha256\s*\()/g;
  let m: RegExpExecArray | null;
  let sealCount = 0;
  while ((m = sealRe.exec(text)) !== null) {
    sealCount++;
    sites.push({
      code: "entangle.self-seal",
      location: `offset ${m.index}`,
      kind: "self-seal",
      message: "SHA-256 digest call — likely self-seal integrity check (ignore for understanding; satisfy for execution).",
    });
  }
  if (sealCount > 0) {
    findings.push({
      stage: "map",
      severity: "medium",
      code: "entangle.self-seal",
      message: `${sealCount} SHA-256 digest site(s) located — integrity glue, not core logic.`,
      detail: { count: sealCount },
    });
  }

  // Scope folding: repeated caller-site binding (bla_bind_scope) markers.
  const foldRe = /\b(?:__bla_bind|bind_scope|callerScope|multiSite)\b/g;
  let foldCount = 0;
  while ((m = foldRe.exec(text)) !== null) {
    foldCount++;
    sites.push({
      code: "entangle.scope-fold",
      location: `offset ${m.index}`,
      kind: "scope-fold",
      message: "Multi-site scope folding marker — state entanglement glue.",
    });
  }
  if (foldCount > 0) {
    findings.push({
      stage: "map",
      severity: "medium",
      code: "entangle.scope-fold",
      message: `${foldCount} scope-folding marker(s) located.`,
    });
  }

  // Sidecar binding: sibling artifact hash references (.wasm/.so/.node sidecars).
  const sidecarRe = /['"]([A-Za-z0-9_./-]+\.(?:wasm|so|node|dll|dylib))['"]\s*[,)]/g;
  let sidecarCount = 0;
  while ((m = sidecarRe.exec(text)) !== null) {
    sidecarCount++;
    sites.push({
      code: "entangle.sidecar",
      location: `offset ${m.index}`,
      kind: "sidecar",
      message: `Sibling artifact reference: ${m[1]} — possible sidecar entanglement.`,
    });
  }
  if (sidecarCount > 0) {
    findings.push({
      stage: "map",
      severity: "low",
      code: "entangle.sidecar",
      message: `${sidecarCount} sibling-artifact reference(s) located.`,
    });
  }

  return { findings, sites };
}
