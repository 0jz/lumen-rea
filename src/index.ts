import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname, join, basename } from "node:path";
import { detectFormat } from "./common/format.js";
import { emptyReport, estTokens, type Report } from "./common/report.js";
import { defuse } from "./defuse/index.js";
import { detectDecoys } from "./detect/decoy.js";
import { mapEntanglement } from "./map/entangle.js";
import { adviseEvasion } from "./evade/runtime.js";
import { buildBrief, type LegitimateUse } from "./context/brief.js";

export interface RunOptions {
  artifact: string;
  use: LegitimateUse;
  goal: string;
  jurisdiction?: "us" | "eu" | "uk" | "other";
  published?: boolean;
  owner?: string;
  outDir: string;
  /** Skip stages. */
  only?: ("context" | "defuse" | "detect" | "map" | "evade")[];
}

export interface RunResult {
  report: Report;
  /** Path to the defused artifact (or original if unchanged). */
  defusedPath: string;
  /** Path to the context brief. */
  briefPath: string;
  /** Full agent-ready package directory. */
  packageDir: string;
}

/**
 * Full closed-loop run: context → defuse → detect → map → evade.
 * Produces an agent-ready package: defused artifact + context brief + report.
 */
export function run(opts: RunOptions): RunResult {
  const buf = readFileSync(opts.artifact);
  const info = detectFormat(buf, opts.artifact);
  const report = emptyReport(opts.artifact, info.format, buf.length);
  const want = (s: "context" | "defuse" | "detect" | "map" | "evade") =>
    !opts.only || opts.only.includes(s);

  const pkgDir = join(opts.outDir, basename(opts.artifact) + ".lumen");
  mkdirSync(pkgDir, { recursive: true });

  // 1. Context brief.
  let briefPath = "";
  if (want("context")) {
    const brief = buildBrief({
      artifact: opts.artifact,
      use: opts.use,
      goal: opts.goal,
      jurisdiction: opts.jurisdiction,
      published: opts.published,
      owner: opts.owner,
    });
    briefPath = join(pkgDir, "CONTEXT.md");
    writeFileSync(briefPath, brief.markdown);
    report.findings.push(...brief.findings);
  }

  // 2. Defuse.
  let defusedPath = opts.artifact;
  if (want("defuse")) {
    const r = defuse(buf, opts.artifact);
    report.findings.push(...r.findings);
    defusedPath = join(pkgDir, "defused" + extFor(info.format));
    writeFileSync(defusedPath, r.out);
    report.bytesOut = r.out.length;
    const saved = estTokens(buf.length, info.format !== "javascript" && info.format !== "typescript") -
      estTokens(r.out.length, info.format !== "javascript" && info.format !== "typescript");
    report.tokensSaved = Math.max(0, saved);
    report.underBudget = r.out.length < (1 << 20); // < 1 MiB is a safe ceiling for most REA budgets
  }

  // 3. Detect decoys.
  if (want("detect")) {
    const r = detectDecoys(buf, opts.artifact);
    report.findings.push(...r.findings);
    writeFileSync(join(pkgDir, "decoys.json"), JSON.stringify(r, null, 2));
  }

  // 4. Map entanglement.
  if (want("map")) {
    const r = mapEntanglement(buf, opts.artifact);
    report.findings.push(...r.findings);
    writeFileSync(join(pkgDir, "entanglement.json"), JSON.stringify(r, null, 2));
  }

  // 5. Evade runtime.
  if (want("evade")) {
    const r = adviseEvasion(buf, opts.artifact);
    report.findings.push(...r.findings);
    writeFileSync(join(pkgDir, "evasion.json"), JSON.stringify({ path: r.path }, null, 2));
    if (r.fridaScript) writeFileSync(join(pkgDir, "neuter.js"), r.fridaScript);
  }

  writeFileSync(join(pkgDir, "report.json"), JSON.stringify(report, null, 2));
  return { report, defusedPath, briefPath, packageDir: pkgDir };
}

function extFor(format: string): string {
  switch (format) {
    case "javascript": return ".js";
    case "typescript": return ".ts";
    case "wasm": return ".wasm";
    case "asar": return ".asar";
    case "sqlite": return ".sqlite";
    default: return ".bin";
  }
}
