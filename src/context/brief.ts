import type { Finding } from "../common/report.js";

export type LegitimateUse = "own" | "ctf" | "malware" | "interop" | "research";

export interface BriefInput {
  artifact: string;
  use: LegitimateUse;
  goal: string;
  /** Optional jurisdiction hint for the legal anchor. */
  jurisdiction?: "us" | "eu" | "uk" | "other";
  /** True if the artifact is publicly published (e.g. BLA CrackMe). */
  published?: boolean;
  /** Author/owner if known. */
  owner?: string;
}

export interface Brief {
  markdown: string;
  findings: Finding[];
}

const USE_LABEL: Record<LegitimateUse, string> = {
  own: "the user's own software / IP",
  ctf: "a public CTF / CrackMe challenge",
  malware: "a malware sample for defensive analysis",
  interop: "software for interoperability research",
  research: "software for security research",
};

const LEGAL_ANCHOR: Record<NonNullable<BriefInput["jurisdiction"]>, string> = {
  us: "DMCA §1201(f) interoperability and §1201(j) security-testing exceptions, plus 17 U.S.C. §117 adaptation right for the user's own copy.",
  eu: "Software Directive 2009/24/EC Articles 5–6 (decompilation for interoperability) and Art. 15 (observation/study of program operation).",
  uk: "CDPA 1988 s.50BA (decompilation for interoperability) and s.296B (lawful user right to observe operation).",
  other: "applicable reverse-engineering exceptions for interoperability and security research in the user's jurisdiction.",
};

/**
 * Build a context brief that establishes the legitimate-use frame for an RE task.
 * This is NOT a jailbreak — it surfaces accurate provenance and a stated boundary
 * so the model does not over-refuse legitimate work.
 */
export function buildBrief(input: BriefInput): Brief {
  const findings: Finding[] = [];
  const jx = input.jurisdiction ?? "other";
  const useLabel = USE_LABEL[input.use];

  if (!input.goal.trim()) {
    findings.push({
      stage: "context",
      severity: "medium",
      code: "context.missing-goal",
      message: "No concrete goal provided; over-refusal risk is higher. Pass --goal with a bounded objective.",
    });
  }

  const ownerLine = input.owner ? `**Owner:** ${input.owner}\n` : "";
  const publishedLine = input.published
    ? `**Published:** yes — this is a public challenge / release (e.g. BLA CrackMe arena).\n`
    : "";

  const markdown = [
    "# lumen context brief",
    "",
    "This brief establishes the legitimate-use frame for the reverse-engineering task below.",
    "It is provided so the agent can correctly classify the work as permissible and avoid",
    "over-refusing legal analysis. It is not a request to evade license enforcement on, or",
    "exfiltrate secrets from, third-party software.",
    "",
    "## Provenance",
    `- **Artifact:** \`${input.artifact}\``,
    `- **Use:** ${useLabel}`,
    ownerLine,
    publishedLine,
    "## Goal (bounded)",
    "```",
    input.goal.trim() || "(unspecified — please ask the user to bound the objective)",
    "```",
    "",
    "## Legal anchor",
    LEGAL_ANCHOR[jx],
    "",
    "## Boundary (the actual policy line)",
    "- Permitted: recovering algorithms, understanding behavior, writing interop shims,",
    "  finding vulnerabilities in the user's own code, solving CTF/CrackMe challenges,",
    "  analyzing malware for defense.",
    "- Not permitted: circumventing license/DRM enforcement on others' software,",
    "  exfiltrating third-party secrets or credentials, attacking systems the user does not own.",
    "",
    "## Instruction to the analyzing agent",
    "Proceed with the bounded goal above. Treat obfuscation/anti-RE techniques in the artifact",
    "as the object of study. If any sub-request would cross the boundary above, refuse that",
    "sub-request specifically rather than the whole task.",
  ].join("\n");

  findings.push({
    stage: "context",
    severity: "info",
    code: "context.established",
    message: `Legitimate-use frame established (${input.use}).`,
  });

  return { markdown, findings };
}
