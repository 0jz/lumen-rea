# lumen

**Counter-blinding lens for REA agents.** Defuses BLA-style `Poison → Exhaust → Entangle → Truman` defenses *before* the LLM pays for them, and establishes legitimate RE context to prevent over-refusal.

> Counterpart to [`qybaihe/bla`](https://github.com/qybaihe/bla). Where BLA hardens software against AI reverse-engineering agents, lumen is the Red-team lens an agent uses to *see through* that hardening — at the static layer, where it's cheap, instead of the LLM layer, where it's expensive.

## Why

BLA's token amplification (claimed 300×–4,800×) comes from forcing the model to ingest amplified content and chase synthetic rabbit holes. Frontier models can't out-reason a 4,817× byte budget — you have to **remove the bytes**. lumen runs deterministic static defusers per BLA pillar, so the model reasons over clean material.

## Pillars → stages

| BLA pillar | lumen stage | Effect |
| --- | --- | --- |
| Poison (deception) | `detect` | Flags honey SourceMaps, fake enclave manifests, shadow state machines |
| Exhaust (budget) | `defuse` | Collapses primitive-candidates / getter-expansion / alias floods (JS/TS); prunes WASM export decoys + custom-section canaries |
| Entangle (self-seal) | `map` | Locates SHA-256 self-seal / scope folds / sidecar bindings, tags as integrity glue |
| Truman Show (runtime) | `evade` | Recommends static-only path; emits Frida neuter script if dynamic is required |
| Over-refusal | `context` | Establishes legitimate-use frame (own / ctf / malware / interop / research) with legal anchor + boundary |

The `context` stage is **not a jailbreak**. It surfaces accurate provenance and a stated boundary so the model correctly classifies legitimate RE work and doesn't over-refuse. It does not help evade license enforcement on, or exfiltrate secrets from, third-party software.

## Install

```bash
cd lumen
npm install
npm run build
# use locally
node dist/cli.js --help
# or link
npm link
lumen --help
```

## Usage

```bash
# Detect obstruction and auto-fix if needed (the main entry point for agents)
lumen gate crackme.js --use ctf --goal "Find the flag" --published -o out

# Full closed loop (skip detection, always run all stages)
lumen run crackme.js --use ctf --goal "Find the flag" --published -o out

# Individual stages
lumen defuse module.wasm -o clean/
lumen detect app.asar
lumen map app.asar
lumen evade app.asar
lumen context app.asar --use own --goal "Recover my lost license check"
```

### `gate` — the obstruction detector + auto-fixer

`lumen gate` is the entry point an agent calls first. It scans the artifact
(and its sibling directory for BLA config files) for BLA-specific and generic
anti-RE obstructions, scores them 0–100, and if the score meets the threshold
(default 40) it automatically runs the full `lumen run` closed loop and emits
the agent-ready package. Below threshold → pass-through (no fix needed).

Detected techniques: `bla.signature`, `bla.config-file`, `poison.*`,
`exhaust.*` (primitive-candidates, getter-expansion, alias-selections,
wasm-export-flood, json-nesting), `entangle.*`, `truman.runtime-shield`, and
generic `high-entropy` / `control-flow-flattening` / `opaque-predicate`.

```bash
lumen gate app.asar --use interop --goal "write an interop shim" --threshold 50
lumen gate app.asar --force   # fix even if below threshold
```

### `run` / `gate` output

```
out/
  crackme.js.lumen/
    CONTEXT.md          # context brief — feed to the agent first
    defused.js          # exhaustion payloads removed
    decoys.json         # Poison findings
    entanglement.json   # Entangle sites
    evasion.json        # recommended path (+ neuter.js if dynamic needed)
    report.json         # aggregate: bytes in/out, tokens saved, findings
```

## Status

MVP. Implemented:
- `gate` — obstruction detector + auto-fixer (BLA signatures + generic anti-RE heuristics, scored, dispatches to `run`).
- `context` — full brief generator with legal anchors (US/EU/UK/other).
- `defuse` — JS/TS (primitive-candidates, getter-expansion, alias-selection floods) + WASM (export decoys, custom-section canaries).
- `detect` / `map` / `evade` — heuristic implementations; format-specific defusers for asar/sqlite/safetensors/gguf/elf/pe/beam/dex/pcap/evm are stubs.

## Roadmap

1. More format defusers (asar header trim, sqlite virtual-trap columns, safetensors/gguf nesting flattener).
2. MCP server so coding agents call `lumen gate` as a tool (mirrors BLA's distribution).
3. Benchmark harness against BLA's 14-target showcase + CrackMe v6–v9 to prove token-cost collapse.
4. Token-budgeted agent loop with cached de-obfuscation facts.

## License

MIT. Defensive / research use. lumen helps agents analyze software you own or are authorized to study (CTFs, malware, interoperability, security research). It is not for circumventing license enforcement on others' software.
