import { detectFormat } from "../common/format.js";
import { defuseJsTs } from "./jsts.js";
import { defuseWasm } from "./wasm.js";
import type { Finding } from "../common/report.js";

export interface DefuseOutput {
  out: Buffer;
  findings: Finding[];
  removed: number;
  format: string;
}

/** Run the appropriate defuser for an artifact. */
export function defuse(buf: Buffer, filename?: string): DefuseOutput {
  const info = detectFormat(buf, filename);
  const findings: Finding[] = [];
  let out = buf;
  let removed = 0;

  switch (info.format) {
    case "javascript":
    case "typescript": {
      const r = defuseJsTs(buf.toString("utf8"));
      out = Buffer.from(r.out, "utf8");
      findings.push(...r.findings);
      removed = r.removed;
      break;
    }
    case "wasm": {
      const r = defuseWasm(buf);
      out = r.out;
      findings.push(...r.findings);
      removed = r.removed;
      break;
    }
    default:
      findings.push({
        stage: "defuse",
        severity: "info",
        code: "defuse.no-defuser",
        message: `No defuser implemented for format "${info.format}" yet. Passing through.`,
      });
  }

  return { out, findings, removed, format: info.format };
}
