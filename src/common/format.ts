export type Format =
  | "javascript"
  | "typescript"
  | "wasm"
  | "asar"
  | "sqlite"
  | "safetensors"
  | "gguf"
  | "elf"
  | "pe"
  | "beam"
  | "dex"
  | "pcap"
  | "evm"
  | "unknown";

export interface FormatInfo {
  format: Format;
  /** Human-readable label. */
  label: string;
  /** Evidence used to identify the format. */
  evidence: string;
}

const MAGIC: ReadonlyArray<[Format, RegExp, string]> = [
  ["wasm", /^\x00asm/, "WASM magic \\x00asm"],
  ["asar", /^04.{0,8}header_size/s, "asar pickle header (4-byte size prefix)"],
  ["sqlite", /^SQLite format 3\x00/, "SQLite magic header"],
  ["safetensors", /^.{8}safetensors/, "safetensors 8-byte length + JSON"],
  ["gguf", /^GGUF/, "GGUF magic"],
  ["elf", /^\x7fELF/, "ELF magic \\x7fELF"],
  ["pe", /^MZ/, "PE/COFF MZ header"],
  ["beam", /^FOR1/, "BEAM FOR1 chunk"],
  ["dex", /^dex\n035\x00/, "DEX magic"],
  ["pcap", /^\xd4\xc3\xb2\xa1|\xa1\xb2\xc3\xd4|\x0a\x0d\x0d\x0a/, "pcap magic"],
];

export function detectFormat(buf: Buffer, filename?: string): FormatInfo {
  const name = (filename ?? "").toLowerCase();

  // Filename + content hints for JS/TS/EVM.
  if (/\.(?:m?js|cjs)$/.test(name) || looksLikeJs(buf)) {
    return { format: "javascript", label: "JavaScript", evidence: "filename/JS heuristics" };
  }
  if (/\.(?:ts|mts|cts)$/.test(name)) {
    return { format: "typescript", label: "TypeScript", evidence: "filename .ts" };
  }
  if (/\.evm\.(?:bin|hex)$/.test(name) || /^0x[0-9a-f]+$/i.test(buf.toString("utf8").trim())) {
    return { format: "evm", label: "EVM bytecode", evidence: "filename/hex content" };
  }

  const head = buf.subarray(0, 64).toString("latin1");
  for (const [format, re, evidence] of MAGIC) {
    if (re.test(head)) {
      return { format, label: labelFor(format), evidence };
    }
  }

  // asar pickle header: first 4 bytes is a little-endian size of the header-size field itself.
  if (buf.length > 8 && buf[0] === 4 && buf[1] === 0 && buf[2] === 0 && buf[3] === 0) {
    return { format: "asar", label: "Electron asar", evidence: "asar pickle size prefix" };
  }

  return { format: "unknown", label: "Unknown", evidence: "no magic match" };
}

function looksLikeJs(buf: Buffer): boolean {
  const head = buf.subarray(0, 256).toString("utf8");
  let score = 0;
  if (/\b(?:function|const|let|var|=>|import|export)\b/.test(head)) score++;
  if (/["'`];?\s*[\r\n]/.test(head)) score++;
  if (/\/\/|\/\*|\*\/|console\.|require\(/.test(head)) score++;
  return score >= 2;
}

function labelFor(f: Format): string {
  switch (f) {
    case "wasm": return "WebAssembly";
    case "asar": return "Electron asar";
    case "sqlite": return "SQLite database";
    case "safetensors": return "Safetensors";
    case "gguf": return "GGUF model";
    case "elf": return "ELF binary";
    case "pe": return "PE/Windows binary";
    case "beam": return "Erlang BEAM";
    case "dex": return "Dalvik DEX";
    case "pcap": return "pcap capture";
    case "evm": return "EVM bytecode";
    default: return f;
  }
}
