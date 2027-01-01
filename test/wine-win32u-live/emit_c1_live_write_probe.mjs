// SPDX-License-Identifier: MIT
// Reproduce the pinned C1 module before enabling the kernel's non-mutating
// write probe. A read refill alone cannot establish writable translations.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [input, emitterDir, evidence] = process.argv.slice(2);
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const raw = new Uint8Array(readFileSync(join(input, "wine-auto-hoist-simd-guestva-marked.wasm")));
assert.equal(sha(raw), "2fc2af10465b115b414fe758ffe4908e974096f6662566f35d6f3fb48f82f1bd");
const { emitGuestVAVariants } = await import(pathToFileURL(join(emitterDir, "guestva_inline_emitter.mjs")));
const options = {
  tlbLayout: JSON.parse(readFileSync(join(emitterDir, "tlb_layout_v1.json"), "utf8")),
  emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
};
const base = emitGuestVAVariants(raw, options).d;
const pinned = readFileSync(join(input, "wine-m1-vtable-auto-simd-up64.wasm"));
assert.equal(sha(pinned), "43417bcd1107089437b2cbd1ef355dfffbb0f8d9d74d6ff1fde5c777b574f3d2");
assert.ok(pinned.equals(base.wasm), "pinned emitter must reproduce C1 byte for byte");
const live = emitGuestVAVariants(raw, { ...options, emitWriteProbeImport: true }).d;
assert.ok(live.report.verification.ok && live.report.emitWriteProbeImport);
const imports = (bytes) => WebAssembly.Module.imports(new WebAssembly.Module(bytes))
  .map(({ module, name, kind }) => [module, name, kind].join(".")).sort();
assert.deepEqual(imports(live.wasm), [...imports(base.wasm), "kwfex_guestva.check_write.function"].sort());
const file = "wine-m1-vtable-auto-simd-up64-wp.wasm";
writeFileSync(join(input, file), live.wasm);
const provenance = {
  file, emitterRevision: "cab9dcb72203d8d272fdd285e645e56ad4e88662",
  rawSha256: sha(raw), reproducedSha256: sha(pinned), liveSha256: sha(live.wasm),
  emitWriteProbeImport: true,
};
writeFileSync(join(evidence, "c1-write-probe.json"), JSON.stringify(provenance, null, 2) + "\n");
console.log("Z2_C1_WRITE_PROBE_EMITTED", provenance);
