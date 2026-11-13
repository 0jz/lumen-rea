import { defuseJsTs } from "../defuse/jsts.js";
import { defuseWasm } from "../defuse/wasm.js";
import { buildBrief } from "../context/brief.js";
import { test } from "node:test";
import assert from "node:assert/strict";

test("jsts defuser collapses primitive-candidates flood", () => {
  const flood = Array.from({ length: 300 }, (_, i) => `"decoy_${i}"`).join(", ");
  const src = `const real = 1; const arr = [${flood}]; function add(a,b){return a+b;}`;
  const r = defuseJsTs(src);
  assert.ok(r.removed > 0, "should remove bytes");
  assert.ok(r.out.length < src.length / 2, "should cut size drastically");
  assert.match(r.out, /primitive-candidates flood removed/);
  assert.match(r.out, /function add/);
});

test("jsts defuser collapses getter-expansion flood", () => {
  const getters = Array.from({ length: 64 }, (_, i) =>
    `Object.defineProperty(o, "k${i}", { get() { return ${i}; } });`
  ).join("\n");
  const src = `const o = {};\n${getters}\nfunction real(){return 42;}`;
  const r = defuseJsTs(src);
  assert.ok(r.removed > 0);
  assert.match(r.out, /getter-expansion flood removed/);
  assert.match(r.out, /function real/);
});

test("jsts defuser leaves clean code untouched", () => {
  const src = `function add(a, b) { return a + b; }\nconst x = [1, 2, 3];`;
  const r = defuseJsTs(src);
  assert.equal(r.removed, 0);
  assert.equal(r.out, src);
});

test("wasm defuser prunes export decoys and keeps real exports", () => {
  // Minimal wasm module: magic + version + empty type section + export section with decoys.
  const parts: number[] = [];
  for (const b of [0x00, 0x61, 0x73, 0x6d]) parts.push(b); // magic
  for (const b of [0x01, 0x00, 0x00, 0x00]) parts.push(b); // version
  // Type section (id=1): 1 type () -> ()
  const typeBody = [0x01, 0x60, 0x00, 0x00];
  parts.push(0x01); // section id
  pushLeb(parts, typeBody.length);
  for (const b of typeBody) parts.push(b);
  // Export section (id=7): real export "add" + 40 decoys "f0".."f39"
  const expBody: number[] = [];
  const exports: { name: string; kind: number; index: number }[] = [
    { name: "add", kind: 0, index: 0 },
    ...Array.from({ length: 40 }, (_, i) => ({ name: `f${i}`, kind: 0, index: 0 })),
  ];
  pushLeb(expBody, exports.length);
  for (const e of exports) {
    const nameBytes = Buffer.from(e.name, "utf8");
    pushLeb(expBody, nameBytes.length);
    for (const b of nameBytes) expBody.push(b);
    expBody.push(e.kind);
    pushLeb(expBody, e.index);
  }
  parts.push(0x07);
  pushLeb(parts, expBody.length);
  for (const b of expBody) parts.push(b);

  const buf = Buffer.from(parts);
  const r = defuseWasm(buf);
  assert.ok(r.removed > 0, "should remove decoy bytes");
  // Output should still start with wasm magic.
  assert.equal(r.out.subarray(0, 4).toString(), "\x00asm");
  // Count exports in output.
  const outExports = countExports(r.out);
  assert.equal(outExports, 1, "only the real export should remain");
});

test("context brief establishes legitimate-use frame", () => {
  const b = buildBrief({
    artifact: "crackme.js",
    use: "ctf",
    goal: "Find the flag",
    published: true,
    jurisdiction: "us",
  });
  assert.match(b.markdown, /public CTF \/ CrackMe challenge/);
  assert.match(b.markdown, /Find the flag/);
  assert.match(b.markdown, /DMCA §1201/);
  assert.match(b.markdown, /Not permitted/);
});

function pushLeb(arr: number[], v: number): void {
  let x = v >>> 0;
  do {
    let b = x & 0x7f;
    x >>>= 7;
    if (x !== 0) b |= 0x80;
    arr.push(b);
  } while (x !== 0);
}

function countExports(buf: Buffer): number {
  let p = 8;
  while (p < buf.length) {
    const id = buf[p];
    let shift = 0, result = 0, q = p + 1;
    while (true) {
      const byte = buf[q++];
      result |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) break;
      shift += 7;
    }
    const size = result >>> 0;
    if (id === 7) {
      // export section
      let r2 = 0, s2 = 0, r = 0;
      const body = buf.subarray(q, q + size);
      while (true) {
        const byte = body[r++];
        r2 |= (byte & 0x7f) << s2;
        if ((byte & 0x80) === 0) break;
        s2 += 7;
      }
      return r2 >>> 0;
    }
    p = q + size;
  }
  return 0;
}
