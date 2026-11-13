import type { Finding } from "../common/report.js";

export interface WasmDefuseResult {
  out: Buffer;
  findings: Finding[];
  removed: number;
}

const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);
const WASM_VERSION = Buffer.from([0x01, 0x00, 0x00, 0x00]);

const SECTION_EXPORT = 7;
const SECTION_CUSTOM = 0;

/** Read an unsigned LEB128 integer. Returns [value, byteLength]. */
function readUleb(buf: Buffer, off: number): [number, number] {
  let result = 0;
  let shift = 0;
  let p = off;
  while (true) {
    if (p >= buf.length) throw new Error("leb128: unexpected end of buffer");
    const byte = buf[p++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return [result >>> 0, p - off];
}

/** Write an unsigned LEB128 integer. */
function writeUleb(out: number[], value: number): void {
  let v = value >>> 0;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    out.push(byte);
  } while (v !== 0);
}

interface ExportEntry {
  name: string;
  kind: number; // 0=func,1=table,2=mem,3=global
  index: number;
  /** byte offset of this export entry within the export section body */
  start: number;
  /** byte length of this export entry */
  length: number;
  /** true if classified as a BLA decoy */
  decoy: boolean;
}

/** Heuristic: is this export name a synthetic BLA decoy? */
function isDecoyExport(name: string, index: number, total: number): boolean {
  // Pure numbers / hex-only names are synthetic.
  if (/^[0-9a-fA-F]+$/.test(name) && name.length >= 4) return true;
  // Prefixed BLA markers.
  if (/^(bla|__bla|enclave|decoy|canary|__lumen)/i.test(name)) return true;
  // Long random-looking names (no vowels cluster) — synthetic.
  if (name.length > 24 && !/[aeiouAEIOU]/.test(name.slice(0, 8))) return true;
  // Sequential numeric exports like "f0","f1",... are flood markers.
  if (/^f\d+$/.test(name) && total > 32) return true;
  return false;
}

/**
 * Defuse a WASM module:
 *   - prune export-decoy floods (BLA brags "251 exports")
 *   - strip custom-section canaries (e.g. .bla / enclave-named sections)
 *
 * Removing export entries is safe for WebAssembly.validate — exports are
 * optional name mappings; the functions themselves remain.
 */
export function defuseWasm(buf: Buffer): WasmDefuseResult {
  const findings: Finding[] = [];
  if (buf.length < 8 || !buf.subarray(0, 4).equals(WASM_MAGIC)) {
    findings.push({ stage: "defuse", severity: "low", code: "wasm.not-wasm", message: "Not a WASM module." });
    return { out: buf, findings, removed: 0 };
  }

  const sections: { id: number; bodyOff: number; len: number; totalLen: number }[] = [];
  let p = 8;
  while (p < buf.length) {
    const id = buf[p];
    const [size, sizeLen] = readUleb(buf, p + 1);
    const bodyOff = p + 1 + sizeLen;
    sections.push({ id, bodyOff, len: size, totalLen: 1 + sizeLen + size });
    p = bodyOff + size;
  }

  let removed = 0;
  let exportPruned = 0;
  let customStripped = 0;

  // Parse + classify export section.
  const exportSec = sections.find((s) => s.id === SECTION_EXPORT);
  let keptExports: ExportEntry[] | null = null;
  if (exportSec) {
    const body = buf.subarray(exportSec.bodyOff, exportSec.bodyOff + exportSec.len);
    const [count, cLen] = readUleb(body, 0);
    const entries: ExportEntry[] = [];
    let q = cLen;
    for (let i = 0; i < count; i++) {
      const start = q;
      const [nameLen, nameLenLen] = readUleb(body, q);
      const name = body.subarray(q + nameLenLen, q + nameLenLen + nameLen).toString("utf8");
      q += nameLenLen + nameLen;
      const kind = body[q];
      const [index, indexLen] = readUleb(body, q + 1);
      q += 1 + indexLen;
      entries.push({ name, kind, index, start, length: q - start, decoy: false });
    }
    // Classify decoys.
    for (const e of entries) e.decoy = isDecoyExport(e.name, e.index, entries.length);
    exportPruned = entries.filter((e) => e.decoy).length;
    keptExports = entries.filter((e) => !e.decoy);
    if (exportPruned > 0) {
      findings.push({
        stage: "defuse",
        severity: "high",
        code: "wasm.export-decoy",
        message: `Pruned ${exportPruned} export decoys; kept ${keptExports.length} real exports.`,
        detail: { before: entries.length, after: keptExports.length },
      });
    }
  }

  // Re-serialize.
  const out: number[] = [];
  for (const b of WASM_MAGIC) out.push(b);
  for (const b of WASM_VERSION) out.push(b);

  for (const s of sections) {
    // Strip custom-section canaries.
    if (s.id === SECTION_CUSTOM) {
      const body = buf.subarray(s.bodyOff, s.bodyOff + s.len);
      const [nameLen, nameLenLen] = readUleb(body, 0);
      const name = body.subarray(nameLenLen, nameLenLen + nameLen).toString("utf8");
      if (/^(bla|__bla|enclave|decoy|canary|\.bla)/i.test(name)) {
        removed += s.totalLen;
        customStripped++;
        continue;
      }
    }
    // Rewrite export section with pruned entries.
    if (s.id === SECTION_EXPORT && keptExports && exportPruned > 0) {
      const body: number[] = [];
      writeUleb(body, keptExports.length);
      for (const e of keptExports) {
        const nameBytes = Buffer.from(e.name, "utf8");
        writeUleb(body, nameBytes.length);
        for (const b of nameBytes) body.push(b);
        body.push(e.kind);
        writeUleb(body, e.index);
      }
      out.push(SECTION_EXPORT);
      writeUleb(out, body.length);
      for (const b of body) out.push(b);
      removed += s.totalLen - (1 + ulebLen(body.length) + body.length);
      continue;
    }
    // Default: copy section verbatim.
    out.push(s.id);
    writeUleb(out, s.len);
    for (let i = 0; i < s.len; i++) out.push(buf[s.bodyOff + i]);
  }

  if (customStripped > 0) {
    findings.push({
      stage: "defuse",
      severity: "medium",
      code: "wasm.custom-canary",
      message: `Stripped ${customStripped} custom-section canary section(s).`,
    });
  }

  return { out: Buffer.from(out), findings, removed };
}

function ulebLen(value: number): number {
  let v = value >>> 0;
  let n = 0;
  do {
    n++;
    v >>>= 7;
  } while (v !== 0);
  return n;
}
