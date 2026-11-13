import { readdirSync, statSync, existsSync, readFileSync } from "node:fs";
import { dirname, join, basename } from "node:path";
import { scanObstruction, type ObstructionScan } from "./obstruction.js";
import { run } from "../index.js";
import type { LegitimateUse } from "../context/brief.js";

export interface GateOptions {
  artifact: string;
  use: LegitimateUse;
  goal: string;
  jurisdiction?: "us" | "eu" | "uk" | "other";
  published?: boolean;
  owner?: string;
  outDir: string;
  /** Override the fix threshold (default 40). */
  threshold?: number;
  /** Force a fix even if below threshold. */
  force?: boolean;
}

export interface GateResult {
  scan: ObstructionScan;
  fixed: boolean;
  packageDir?: string;
  defusedPath?: string;
  briefPath?: string;
}

/**
 * The gate: detect BLA or any other obstruction, then call lumen to fix it.
 *
 * 1. Scan the artifact (and its sibling directory for BLA config files).
 * 2. If obstruction score >= threshold (or --force), run the full lumen
 *    closed loop (context -> defuse -> detect -> map -> evade) and emit an
 *    agent-ready package.
 * 3. Otherwise pass through (no fix needed).
 */
export function gate(opts: GateOptions): GateResult {
  const buf = opts.artifact ? readFileSafe(opts.artifact) : Buffer.alloc(0);
  const dir = existsSync(opts.artifact) ? dirname(opts.artifact) : ".";
  const siblings = listSiblingFiles(dir);
  const scan = scanObstruction(buf, opts.artifact, siblings);

  const threshold = opts.threshold ?? 40;
  const shouldFix = opts.force || (scan.obstructed && scan.score >= threshold);

  if (!shouldFix) {
    return { scan, fixed: false };
  }

  const r = run({
    artifact: opts.artifact,
    use: opts.use,
    goal: opts.goal || "Reverse engineer the artifact's core logic; ignore obfuscation/anti-RE glue.",
    jurisdiction: opts.jurisdiction,
    published: opts.published,
    owner: opts.owner,
    outDir: opts.outDir,
  });

  return {
    scan,
    fixed: true,
    packageDir: r.packageDir,
    defusedPath: r.defusedPath,
    briefPath: r.briefPath,
  };
}

function readFileSafe(p: string): Buffer {
  try {
    return readFileSync(p);
  } catch {
    return Buffer.alloc(0);
  }
}

function listSiblingFiles(dir: string): string[] {
  try {
    return readdirSync(dir)
      .filter((f) => {
        try {
          return statSync(join(dir, f)).isFile();
        } catch {
          return false;
        }
      })
      .map((f) => f.toLowerCase());
  } catch {
    return [];
  }
}
