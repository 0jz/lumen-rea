import type { Finding } from "../common/report.js";

export interface EvasionReport {
  findings: Finding[];
  /** Recommended analysis path. */
  path: "static-only" | "dynamic-with-neuter";
  /** Frida script to neuter runtime-shield detections, if dynamic is required. */
  fridaScript?: string;
}

/**
 * Counter BLA's "Runtime Truman Show": recommends a static-only analysis path
 * (no debugger attach → no synthetic telemetry). If dynamic is required,
 * emits a Frida script that neuters CDP / Node Inspector / Frida / WebDriver
 * detection routines so you observe real behavior.
 */
export function adviseEvasion(buf: Buffer, filename?: string): EvasionReport {
  const findings: Finding[] = [];
  const text = buf.subarray(0, Math.min(buf.length, 1 << 20)).toString("latin1");

  const detectors = [
    { re: /Runtime\.inspect|inspector\.open|--inspect\b/, code: "truman.node-inspector" },
    { re: /process\.versions\.electron|app\.on\s*\(\s*['"]web-contents|CDP|chrome-debugging-protocol/, code: "truman.cdp" },
    { re: /\bFrida\b|frida-agent|Interceptor\.attach/, code: "truman.frida" },
    { re: /webdriver|navigator\.webdriver|selenium/, code: "truman.webdriver" },
  { re: /runtime-shield|RuntimeShield/, code: "truman.runtime-shield" },
  ];

  const found: string[] = [];
  for (const d of detectors) {
    if (d.re.test(text)) found.push(d.code);
  }

  if (found.length === 0) {
    findings.push({
      stage: "evade",
      severity: "info",
      code: "evade.no-detectors",
      message: "No runtime-shield detectors found. Static analysis is safe.",
    });
    return { findings, path: "static-only" };
  }

  findings.push({
    stage: "evade",
    severity: "high",
    code: "evade.detectors-present",
    message: `Runtime-shield detectors present: ${found.join(", ")}. Prefer static analysis to avoid synthetic telemetry.`,
    detail: { detectors: found },
  });

  const fridaScript = [
    "// lumen: neuter BLA runtime-shield detectors so dynamic analysis sees real behavior.",
    "// Only run against software you own / are authorized to analyze.",
    "const Interceptor = require('frida').Interceptor || global.Interceptor;",
    "",
    "function neuter(pattern, replacement) {",
    "  try {",
    "    const mod = Process.findModuleByName(pattern) || Process.findModuleByName(null);",
    "    if (!mod) return;",
    "    Interceptor.attach(mod.base, { onEnter() { this.returnValue = replacement; } });",
    "  } catch (e) { /* best-effort */ }",
    "}",
    "",
    "// Lie about debugger / inspector / webdriver presence.",
    "Process.enumerateModules().forEach(mod => {",
    "  if (/inspector|frida|webdriver|runtime-shield/i.test(mod.name)) {",
    "    try { Interceptor.replace(mod.base, new NativeCallback(() => 0, 'int', [])); } catch (e) {}",
    "  }",
    "});",
    "",
    "// Override JS-level detectors (Node/Electron).",
    "if (typeof process !== 'undefined') {",
    "  try { Object.defineProperty(process, 'inspector', { value: undefined }); } catch (e) {}",
    "  try { Object.defineProperty(process.versions, 'electron', { value: undefined }); } catch (e) {}",
    "}",
    "if (typeof navigator !== 'undefined') {",
    "  try { Object.defineProperty(navigator, 'webdriver', { get: () => false }); } catch (e) {}",
    "}",
  ].join("\n");

  return { findings, path: "dynamic-with-neuter", fridaScript };
}
