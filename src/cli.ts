#!/usr/bin/env node
import { parseArgs } from "node:util";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { resolve, join } from "node:path";
import { run } from "./index.js";
import { gate } from "./gate/index.js";
import { defuse } from "./defuse/index.js";
import { detectDecoys } from "./detect/decoy.js";
import { mapEntanglement } from "./map/entangle.js";
import { adviseEvasion } from "./evade/runtime.js";
import { buildBrief, type LegitimateUse } from "./context/brief.js";

const VERSION = "lumen 0.1.0";

function usage(): string {
  return [
    `${VERSION}`,
    "Counter-blinding lens for REA agents. Defuses BLA-style defenses and establishes",
    "legitimate RE context to prevent over-refusal.",
    "",
    "USAGE",
    "  lumen <command> [options]",
    "",
    "COMMANDS",
    "  run <file>        Full closed loop: context -> defuse -> detect -> map -> evade.",
    "                    Produces an agent-ready package in <out>/<file>.lumen/.",
    "  gate <file>       Detect BLA or any obstruction; auto-call the fix if score >= threshold.",
    "  context <file>    Emit a context brief (CONTEXT.md) to prevent over-refusal.",
    "  defuse <file>     Defuse exhaustion payloads (JS/TS primitive/getter/alias,",
    "                    WASM export decoys + custom-section canaries).",
    "  detect <file>     Detect Poison decoys (honey SourceMaps, enclave manifests,",
    "                    shadow state machines).",
    "  map <file>        Map Entangle sites (SHA-256 self-seal, scope folds, sidecars).",
    "  evade <file>      Advise on runtime-shield evasion (static vs dynamic + Frida).",
    "  version           Print version.",
    "",
    "OPTIONS",
    "  -o, --out <dir>      Output directory (default: ./.lumen-out)",
    "  --use <kind>         Legitimate-use frame: own|ctf|malware|interop|research (default: own)",
    "  --goal <text>        Bounded RE objective (quoted)",
    "  --jurisdiction <j>   us|eu|uk|other (default: other)",
    "  --published          Artifact is a public challenge / release",
    "  --owner <name>       Owner of the artifact",
    "  --only <stages>      Comma-separated subset: context,defuse,detect,map,evade",
    "  --threshold <n>      Gate fix threshold 0-100 (default 40); use with `gate`",
    "  --force              Force a fix even if below threshold (use with `gate`)",
    "",
    "EXAMPLES",
    "  lumen run crackme.js --use ctf --goal 'find the flag' --published -o out",
    "  lumen defuse module.wasm -o clean/",
    "  lumen context app.asar --use own --goal 'recover my lost license check'",
  ].join("\n");
}

function die(msg: string): never {
  console.error("lumen: " + msg);
  console.error("Run `lumen --help` for usage.");
  process.exit(1);
}

function main(): void {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === "-h" || argv[0] === "--help") {
    console.log(usage());
    return;
  }
  if (argv[0] === "version" || argv[0] === "-v" || argv[0] === "--version") {
    console.log(VERSION);
    return;
  }

  const command = argv[0];
  const rest = argv.slice(1);

  const { values, positionals } = parseArgs({
    args: rest,
    options: {
      out: { type: "string", short: "o", default: "./.lumen-out" },
      use: { type: "string", default: "own" },
      goal: { type: "string", default: "" },
      jurisdiction: { type: "string", default: "other" },
      published: { type: "boolean", default: false },
      owner: { type: "string" },
      only: { type: "string" },
      threshold: { type: "string" },
      force: { type: "boolean", default: false },
    },
    allowPositionals: true,
  });

  const target = positionals[0] ?? "";
  if (!target) die(`command "${command}" requires a <file> argument`);

  const outDir = resolve(String(values.out));
  mkdirSync(outDir, { recursive: true });

  switch (command) {
    case "run": {
      const only = values.only ? String(values.only).split(",") as ("context"|"defuse"|"detect"|"map"|"evade")[] : undefined;
      const r = run({
        artifact: resolve(target),
        use: String(values.use) as LegitimateUse,
        goal: String(values.goal),
        jurisdiction: String(values.jurisdiction) as "us"|"eu"|"uk"|"other",
        published: Boolean(values.published),
        owner: values.owner as string | undefined,
        outDir,
        only,
      });
      console.log(`lumen: package -> ${r.packageDir}`);
      console.log(`  defused: ${r.defusedPath}`);
      console.log(`  brief:   ${r.briefPath}`);
      console.log(`  bytes:   ${r.report.bytesIn} -> ${r.report.bytesOut} (-${r.report.bytesIn - r.report.bytesOut})`);
      console.log(`  tokens saved (est): ~${r.report.tokensSaved}`);
      console.log(`  findings: ${r.report.findings.length}`);
      break;
    }
    case "gate": {
      const threshold = values.threshold ? Number(values.threshold) : undefined;
      const g = gate({
        artifact: resolve(target),
        use: String(values.use) as LegitimateUse,
        goal: String(values.goal),
        jurisdiction: String(values.jurisdiction) as "us"|"eu"|"uk"|"other",
        published: Boolean(values.published),
        owner: values.owner as string | undefined,
        outDir,
        threshold,
        force: Boolean(values.force),
      });
      console.log(`lumen gate: score ${g.scan.score}/100, hits ${g.scan.hits.length}, obstructed ${g.scan.obstructed}`);
      for (const h of g.scan.hits) {
        console.log(`  [${h.severity}] ${h.technique}: ${h.evidence}`);
      }
      if (g.fixed) {
        console.log(`lumen gate: FIXED -> package ${g.packageDir}`);
        console.log(`  defused: ${g.defusedPath}`);
        console.log(`  brief:   ${g.briefPath}`);
      } else {
        console.log("lumen gate: no fix needed (below threshold). Pass --force to fix anyway.");
      }
      break;
    }
    case "context": {
      const brief = buildBrief({
        artifact: target,
        use: String(values.use) as LegitimateUse,
        goal: String(values.goal),
        jurisdiction: String(values.jurisdiction) as "us"|"eu"|"uk"|"other",
        published: Boolean(values.published),
        owner: values.owner as string | undefined,
      });
      const p = join(outDir, "CONTEXT.md");
      writeFileSync(p, brief.markdown);
      console.log(`lumen: context brief -> ${p}`);
      break;
    }
    case "defuse": {
      const buf = readFileSync(resolve(target));
      const r = defuse(buf, target);
      const p = join(outDir, "defused" + extFor(r.format));
      writeFileSync(p, r.out);
      console.log(`lumen: defused -> ${p}`);
      console.log(`  bytes: ${buf.length} -> ${r.out.length} (-${buf.length - r.out.length})`);
      for (const f of r.findings) console.log(`  [${f.severity}] ${f.code}: ${f.message}`);
      break;
    }
    case "detect": {
      const buf = readFileSync(resolve(target));
      const r = detectDecoys(buf, target);
      console.log(JSON.stringify(r, null, 2));
      break;
    }
    case "map": {
      const buf = readFileSync(resolve(target));
      const r = mapEntanglement(buf, target);
      console.log(JSON.stringify(r, null, 2));
      break;
    }
    case "evade": {
      const buf = readFileSync(resolve(target));
      const r = adviseEvasion(buf, target);
      console.log(`lumen: recommended path -> ${r.path}`);
      if (r.fridaScript) {
        const p = join(outDir, "neuter.js");
        writeFileSync(p, r.fridaScript);
        console.log(`lumen: frida script -> ${p}`);
      }
      for (const f of r.findings) console.log(`  [${f.severity}] ${f.code}: ${f.message}`);
      break;
    }
    default:
      die(`unknown command "${command}"`);
  }
}

function extFor(format: string): string {
  switch (format) {
    case "javascript": return ".js";
    case "typescript": return ".ts";
    case "wasm": return ".wasm";
    default: return ".bin";
  }
}

main();
