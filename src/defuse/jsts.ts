import { parse } from "acorn";
import type { Finding } from "../common/report.js";

export interface DefuseResult {
  out: string;
  findings: Finding[];
  removed: number;
}

/**
 * Defuse BLA's JavaScript/TypeScript exhaustion payloads:
 *   - primitive-candidates flood: huge arrays of synthetic string/number literals
 *   - getter-expansion flood: long runs of Object.defineProperty(<obj>, "<k>", { get })
 *   - alias-selection flood: repeated `var _0xNNNN = _0xMMMM;` alias chains
 *
 * Strategy: deterministic, conservative text transforms that only remove
 * synthetic-looking floods, then validate the result still parses.
 */
export function defuseJsTs(src: string): DefuseResult {
  const findings: Finding[] = [];
  let out = src;
  let removed = 0;

  const r1 = collapsePrimitiveArrays(out);
  out = r1.out;
  removed += r1.removed;
  if (r1.removed) {
    findings.push({
      stage: "defuse",
      severity: "high",
      code: "jsts.primitive-candidates",
      message: `Collapsed ${r1.count} primitive-candidate flood array(s); removed ~${r1.removed} bytes.`,
      detail: { arrays: r1.count },
    });
  }

  const r2 = collapseGetterExpansion(out);
  out = r2.out;
  removed += r2.removed;
  if (r2.removed) {
    findings.push({
      stage: "defuse",
      severity: "high",
      code: "jsts.getter-expansion",
      message: `Collapsed ${r2.count} getter-expansion run(s); removed ~${r2.removed} bytes.`,
      detail: { runs: r2.count },
    });
  }

  const r3 = dedupeAliasChains(out);
  out = r3.out;
  removed += r3.removed;
  if (r3.removed) {
    findings.push({
      stage: "defuse",
      severity: "medium",
      code: "jsts.alias-selections",
      message: `Collapsed ${r3.count} alias-selection chain(s); removed ~${r3.removed} bytes.`,
      detail: { chains: r3.count },
    });
  }

  // Validate the result still parses (loose: ignore if it was already unparseable).
  try {
    parse(out, { ecmaVersion: "latest", sourceType: "module" });
    findings.push({
      stage: "defuse",
      severity: "info",
      code: "jsts.valid",
      message: "Defused output parses as valid JS.",
    });
  } catch (e) {
    // Only warn if the *original* parsed but the *output* doesn't — we may have broken it.
    let origOk = false;
    try {
      parse(src, { ecmaVersion: "latest", sourceType: "module" });
      origOk = true;
    } catch {
      /* original was already broken (e.g. TS) — fine */
    }
    if (origOk) {
      findings.push({
        stage: "defuse",
        severity: "high",
        code: "jsts.broken",
        message: `Defused output failed to parse; reverting. ${(e as Error).message}`,
      });
      return { out: src, findings, removed: 0 };
    }
  }

  return { out, findings, removed };
}

/** Collapse array literals with > THRESHOLD string/number literals. */
function collapsePrimitiveArrays(src: string): { out: string; removed: number; count: number } {
  const THRESHOLD = 64;
  let count = 0;
  // Match `[ "a", "b", ... ]` or `[ 1, 2, ... ]` style arrays, possibly multi-line.
  const re = /\[([\s\S]*?)\]/g;
  let out = src;
  let removed = 0;
  let m: RegExpExecArray | null;
  // Iterate on a snapshot to avoid index drift after replacement.
  const matches: { index: number; length: number; inner: string }[] = [];
  while ((m = re.exec(src)) !== null) {
    const inner = m[1];
    const literals = inner.match(/(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|-?\d+(?:\.\d+)?)/g);
    if (literals && literals.length > THRESHOLD) {
      matches.push({ index: m.index, length: m[0].length, inner });
    }
  }
  // Replace from the end to keep indices valid.
  for (const hit of matches.reverse()) {
    const literals = hit.inner.match(/(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|-?\d+(?:\.\d+)?)/g)!;
    const replacement = `/* lumen: primitive-candidates flood removed (${literals.length} literals) */[]`;
    out = out.slice(0, hit.index) + replacement + out.slice(hit.index + hit.length);
    removed += hit.length - replacement.length;
    count++;
  }
  return { out, removed, count };
}

/** Collapse long runs of `Object.defineProperty(<obj>, "<k>", { get: ... })`. */
function collapseGetterExpansion(src: string): { out: string; removed: number; count: number } {
  const THRESHOLD = 32;
  const re = /Object\.defineProperty\(\s*[^,]+,\s*["'`]([^"'`]+)["'`]\s*,\s*\{[\s\S]*?\bget\b\s*[:({]/g;
  // Find start indices of each match.
  const starts: number[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) starts.push(m.index);
  if (starts.length < THRESHOLD) return { out: src, removed: 0, count: 0 };

  // Greedily group consecutive defineProperty calls that are near each other (< 4kb apart).
  let count = 0;
  let removed = 0;
  let out = src;
  let i = 0;
  const replacements: { start: number; end: number }[] = [];
  while (i < starts.length) {
    let j = i;
    while (j + 1 < starts.length && starts[j + 1] - starts[j] < 4096) j++;
    if (j - i + 1 >= THRESHOLD) {
      // Find the end of the last call in this run: next `});` after starts[j].
      const tail = out.indexOf("});", starts[j]);
      if (tail !== -1) {
        replacements.push({ start: starts[i], end: tail + 3 });
      }
    }
    i = j + 1;
  }
  for (const r of replacements.reverse()) {
    const block = out.slice(r.start, r.end);
    const n = (block.match(/Object\.defineProperty/g) || []).length;
    const replacement = `/* lumen: getter-expansion flood removed (${n} getters) */`;
    out = out.slice(0, r.start) + replacement + out.slice(r.end);
    removed += r.end - r.start - replacement.length;
    count++;
  }
  return { out, removed, count };
}

/** Collapse `var _0xNNNN = _0xMMMM;` alias chains (repeated identical rebindings). */
function dedupeAliasChains(src: string): { out: string; removed: number; count: number } {
  const THRESHOLD = 64;
  const re = /\b(?:var|let|const)\s+(_0x[0-9a-fA-F]+)\s*=\s*(_0x[0-9a-fA-F]+)\s*;?\s*/g;
  const matches: { index: number; length: number; name: string; src: string }[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) {
    matches.push({ index: m.index, length: m[0].length, name: m[1], src: m[2] });
  }
  if (matches.length < THRESHOLD) return { out: src, removed: 0, count: 0 };

  // Collapse consecutive chains where the same alias target repeats.
  let count = 0;
  let removed = 0;
  let out = src;
  const replacements: { start: number; end: number; n: number }[] = [];
  let i = 0;
  while (i < matches.length) {
    let j = i;
    let last = matches[i].src;
    while (j + 1 < matches.length && matches[j + 1].index - (matches[j].index + matches[j].length) < 200) {
      j++;
      last = matches[j].src;
    }
    if (j - i + 1 >= THRESHOLD) {
      replacements.push({
        start: matches[i].index,
        end: matches[j].index + matches[j].length,
        n: j - i + 1,
      });
    }
    i = j + 1;
  }
  for (const r of replacements.reverse()) {
    const replacement = `/* lumen: alias-selection flood removed (${r.n} aliases) */`;
    out = out.slice(0, r.start) + replacement + out.slice(r.end);
    removed += r.end - r.start - replacement.length;
    count++;
  }
  return { out, removed, count };
}
