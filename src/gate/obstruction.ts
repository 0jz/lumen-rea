import type { Finding } from "../common/report.js";

export type ObstructionTechnique =
  | "bla.signature"
  | "bla.config-file"
  | "poison.honey-sourcemap"
  | "poison.enclave-manifest"
  | "poison.shadow-state-machine"
  | "exhaust.primitive-candidates"
  | "exhaust.getter-expansion"
  | "exhaust.alias-selections"
  | "exhaust.wasm-export-flood"
  | "exhaust.json-nesting"
  | "exhaust.asar-header"
  | "entangle.self-seal"
  | "entangle.scope-fold"
  | "entangle.sidecar"
  | "truman.runtime-shield"
  | "generic.high-entropy"
  | "generic.control-flow-flattening"
  | "generic.opaque-predicate";

export interface ObstructionHit {
  technique: ObstructionTechnique;
  severity: "low" | "medium" | "high";
  evidence: string;
  location?: string;
}

export interface ObstructionScan {
  obstructed: boolean;
  /** 0–100 obstruction score. >=40 triggers a fix. */
  score: number;
  hits: ObstructionHit[];
  findings: Finding[];
}

/** High-confidence BLA markers — a single hit is strong evidence of BLA. */
const BLA_SIGNATURES_HIGH = [
  "bla-agents",
  "bla_weave_plan",
  "bla_harden",
  "bla_verify",
  "bla_verify_weave",
  "bla_encrypt_strings",
  "bla_bind_scope",
  "blaVitePlugin",
  "blind-llm-agents",
  "enclave_unseal_payload",
  "counter-rea",
];

/** Low-confidence BLA markers — only count alongside other evidence. */
const BLA_SIGNATURES_LOW = [
  "honeySourceMaps",
  "sidecar-entangle",
  "self-seal",
  "runtime-shield",
  "VLQ v3",
  "bankrupt",
];

/** BLA config / manifest filenames. */
const BLA_FILES = [".blarc", "bla.config.json", ".bla-manifest.json"];

const SEVERITY_POINTS: Record<ObstructionHit["severity"], number> = {
  low: 8,
  medium: 18,
  high: 30,
};

/**
 * Scan an artifact for BLA-specific and generic anti-RE obstructions.
 * Returns a scored report; `obstructed` is true when score >= threshold.
 */
export function scanObstruction(buf: Buffer, filename?: string, siblingFiles?: string[]): ObstructionScan {
  const hits: ObstructionHit[] = [];
  const findings: Finding[] = [];
  const text = buf.subarray(0, Math.min(buf.length, 1 << 20)).toString("latin1");
  const name = (filename ?? "").toLowerCase();

  // --- BLA-specific signatures ---
  const highHits: string[] = [];
  const lowHits: string[] = [];
  for (const sig of BLA_SIGNATURES_HIGH) {
    if (text.indexOf(sig) !== -1) highHits.push(sig);
  }
  for (const sig of BLA_SIGNATURES_LOW) {
    if (text.indexOf(sig) !== -1) lowHits.push(sig);
  }
  if (highHits.length >= 1) {
    hits.push({ technique: "bla.signature", severity: "high", evidence: `high-confidence BLA marker(s): ${highHits.join(", ")}` });
  } else if (lowHits.length >= 3) {
    hits.push({ technique: "bla.signature", severity: "medium", evidence: `low-confidence BLA markers: ${lowHits.join(", ")}` });
  }
  for (const f of BLA_FILES) {
    if (siblingFiles?.some((s) => s.toLowerCase() === f) || name === f) {
      hits.push({ technique: "bla.config-file", severity: "high", evidence: `BLA file "${f}" present` });
    }
  }

  // --- Poison ---
  if (/sourceMappingURL[^\s]*\.(map|json)/i.test(text) && buf.length > 64 * 1024) {
    hits.push({ technique: "poison.honey-sourcemap", severity: "medium", evidence: "SourceMap reference in large file" });
  }
  const enclave = (text.match(/\b(SGX|TPM2?|Secure\s*Enclave|enclave_unseal_payload)\b/gi) || []).length;
  if (enclave > 0) hits.push({ technique: "poison.enclave-manifest", severity: "high", evidence: `${enclave} enclave/TPM reference(s)` });
  const switches = (text.match(/switch\s*\(/g) || []).length;
  if (switches >= 8) hits.push({ technique: "poison.shadow-state-machine", severity: "low", evidence: `${switches} switch statements` });

  // --- Exhaust (JS/TS) ---
  const primArrays = countLargePrimitiveArrays(text);
  if (primArrays > 0) hits.push({ technique: "exhaust.primitive-candidates", severity: "high", evidence: `${primArrays} large primitive array(s)` });
  const getters = (text.match(/Object\.defineProperty\(\s*[^,]+,\s*["'`][^"'`]+["'`]\s*,\s*\{[\s\S]*?\bget\b/g) || []).length;
  if (getters >= 32) hits.push({ technique: "exhaust.getter-expansion", severity: "high", evidence: `${getters} getter definition(s)` });
  const aliases = (text.match(/\b(?:var|let|const)\s+_0x[0-9a-fA-F]+\s*=\s*_0x[0-9a-fA-F]+/g) || []).length;
  if (aliases >= 64) hits.push({ technique: "exhaust.alias-selections", severity: "medium", evidence: `${aliases} alias rebind(s)` });

  // --- Exhaust (WASM) ---
  if (buf.subarray(0, 4).toString("latin1") === "\x00asm") {
    const exports = countWasmExports(buf);
    if (exports >= 64) hits.push({ technique: "exhaust.wasm-export-flood", severity: "high", evidence: `${exports} exports` });
  }

  // --- Exhaust (JSON nesting: safetensors/gguf) ---
  const nesting = maxJsonNesting(text);
  if (nesting >= 32) hits.push({ technique: "exhaust.json-nesting", severity: "high", evidence: `JSON nesting depth ${nesting}` });

  // --- Entangle ---
  const seals = (text.match(/(?:createHash\s*\(\s*['"]sha256['"]|crypto\.subtle\.digest\s*\(\s*['"]SHA-256['"])/gi) || []).length;
  if (seals > 0) hits.push({ technique: "entangle.self-seal", severity: "medium", evidence: `${seals} SHA-256 digest site(s)` });
  if (/\b(?:__bla_bind|bind_scope|callerScope|multiSite)\b/i.test(text)) {
    hits.push({ technique: "entangle.scope-fold", severity: "medium", evidence: "scope-folding marker" });
  }
  const sidecars = (text.match(/['"][A-Za-z0-9_./-]+\.(?:wasm|so|node|dll|dylib)['"]/g) || []).length;
  if (sidecars >= 2) hits.push({ technique: "entangle.sidecar", severity: "low", evidence: `${sidecars} sibling-artifact ref(s)` });

  // --- Truman (match actual detector *code*, not prose mentions) ---
  if (/(?:process\.inspector|navigator\.webdriver|Interceptor\.attach|Runtime\.inspect\b|app\.on\s*\(\s*['"]web-contents|frida-agent)/i.test(text)) {
    hits.push({ technique: "truman.runtime-shield", severity: "high", evidence: "runtime-shield detector code present" });
  }

  // --- Generic ---
  const entropy = shannonEntropy(buf.subarray(0, Math.min(buf.length, 65536)));
  if (entropy > 7.5) hits.push({ technique: "generic.high-entropy", severity: "medium", evidence: `entropy ${entropy.toFixed(2)} bits/byte` });
  const flatten = (text.match(/while\s*\(\s*true\s*\)[\s\S]{0,200}?switch/g) || []).length;
  if (flatten >= 3) hits.push({ technique: "generic.control-flow-flattening", severity: "medium", evidence: `${flatten} flatten dispatcher(s)` });
  if (/\b7\s*\*\s*x\s*\*\s*2\s*-\s*1\b|opaque\s*predicate/i.test(text)) {
    hits.push({ technique: "generic.opaque-predicate", severity: "low", evidence: "number-theoretic opaque predicate pattern" });
  }

  // --- Score ---
  let score = 0;
  for (const h of hits) score += SEVERITY_POINTS[h.severity];
  score = Math.min(100, score);
  const obstructed = score >= 40;

  for (const h of hits) {
    findings.push({
      stage: "gate",
      severity: h.severity,
      code: `gate.${h.technique}`,
      message: `${h.technique}: ${h.evidence}`,
      location: h.location,
    });
  }
  findings.push({
    stage: "gate",
    severity: obstructed ? "high" : "info",
    code: obstructed ? "gate.obstructed" : "gate.clean",
    message: obstructed
      ? `Obstruction detected (score ${score}/100); will dispatch to lumen fix.`
      : `No significant obstruction (score ${score}/100); pass-through.`,
    detail: { score, hitCount: hits.length },
  });

  return { obstructed, score, hits, findings };
}

function countLargePrimitiveArrays(text: string): number {
  const re = /\[([\s\S]*?)\]/g;
  let m: RegExpExecArray | null;
  let count = 0;
  while ((m = re.exec(text)) !== null) {
    const literals = m[1].match(/(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|-?\d+(?:\.\d+)?)/g);
    if (literals && literals.length > 64) count++;
  }
  return count;
}

function countWasmExports(buf: Buffer): number {
  try {
    let p = 8;
    while (p < buf.length) {
      const id = buf[p];
      const [size, sizeLen] = readUleb(buf, p + 1);
      const body = p + 1 + sizeLen;
      if (id === 7) {
        const [count] = readUleb(buf, body);
        return count;
      }
      p = body + size;
    }
  } catch {
    /* not parseable */
  }
  return 0;
}

function readUleb(buf: Buffer, off: number): [number, number] {
  let result = 0, shift = 0, p = off;
  while (true) {
    const byte = buf[p++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return [result >>> 0, p - off];
}

function maxJsonNesting(text: string): number {
  let max = 0, depth = 0;
  for (let i = 0; i < text.length && i < 1 << 20; i++) {
    const c = text[i];
    if (c === "{" || c === "[") { depth++; if (depth > max) max = depth; }
    else if (c === "}" || c === "]") depth = Math.max(0, depth - 1);
  }
  return max;
}

function shannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Array(256).fill(0);
  for (const b of buf) counts[b]++;
  let h = 0;
  for (const c of counts) {
    if (c === 0) continue;
    const p = c / buf.length;
    h -= p * Math.log2(p);
  }
  return h;
}
