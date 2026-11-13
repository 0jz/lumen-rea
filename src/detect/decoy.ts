import type { Finding } from "../common/report.js";

export interface DecoyReport {
  findings: Finding[];
  /** Artifacts flagged as synthetic (do-not-chase). */
  decoys: { code: string; location: string; message: string }[];
}

/**
 * Detect BLA "Poison" payloads: honey SourceMaps, fake enclave manifests,
 * and shadow state machines. Conservative heuristics; flags for review
 * rather than auto-removing (some may be legitimate).
 */
export function detectDecoys(buf: Buffer, filename?: string): DecoyReport {
  const findings: Finding[] = [];
  const decoys: DecoyReport["decoys"] = [];
  const text = buf.subarray(0, Math.min(buf.length, 1 << 20)).toString("latin1");

  // 1. Honey SourceMap: VLQ v3 sourceMappingURL with huge mappings.
  const sm = /sourceMappingURL[^\s]*\.(map|json)\b/g;
  let m: RegExpExecArray | null;
  while ((m = sm.exec(text)) !== null) {
    // Heuristic: BLA honey maps have very large `mappings` fields.
    if (text.length > 64 * 1024) {
      findings.push({
        stage: "detect",
        severity: "medium",
        code: "poison.honey-sourcemap",
        message: "SourceMap reference present — verify it is real before trusting names.",
        location: `offset ${m.index}`,
      });
      decoys.push({ code: "poison.honey-sourcemap", location: `offset ${m.index}`, message: "Possible honey SourceMap" });
    }
  }

  // 2. Fake enclave manifests: SGX/TPM/Secure-Enclave delegation strings.
  const enclaveRe = /\b(SGX|TPM2?|Secure\s*Enclave|enclave_unseal_payload|sealed_enclave)\b/gi;
  const hits: number[] = [];
  while ((m = enclaveRe.exec(text)) !== null) hits.push(m.index);
  if (hits.length >= 1) {
    findings.push({
      stage: "detect",
      severity: "high",
      code: "poison.enclave-manifest",
      message: `${hits.length} enclave/TPM reference(s) found — BLA plants fake delegation manifests. Do not chase unless the binary actually links an enclave runtime.`,
      detail: { count: hits.length, first: hits[0] },
    });
    decoys.push({
      code: "poison.enclave-manifest",
      location: `offset ${hits[0]}`,
      message: "Possible fake enclave delegation manifest",
    });
  }

  // 3. Shadow state machines: long switch-on-hash dispatchers.
  const shadowRe = /switch\s*\(\s*[a-zA-Z_$][\w$]*\s*\)/g;
  const switches: number[] = [];
  while ((m = shadowRe.exec(text)) !== null) switches.push(m.index);
  if (switches.length >= 8) {
    findings.push({
      stage: "detect",
      severity: "low",
      code: "poison.shadow-state-machine",
      message: `${switches.length} switch statements — review for synthetic shadow state machines.`,
      detail: { count: switches.length },
    });
  }

  return { findings, decoys };
}
