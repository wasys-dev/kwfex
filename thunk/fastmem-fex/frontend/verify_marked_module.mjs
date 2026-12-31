// SPDX-License-Identifier: MIT
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const rewriterPath = process.argv[2];
const { validateAndInspect } = await import(pathToFileURL(rewriterPath).href);
const [wasmPath, watPath, llvmReportPath, negativePath, outputPath] = process.argv.slice(3);
if (![wasmPath, watPath, llvmReportPath, negativePath, outputPath].every(Boolean)) {
  throw new Error("usage: verify_marked_module.mjs <pinned-rewriter-module> <marked.wasm> <marked.wat> <llvm-report.json> <negative.log> <report.json>");
}

const wasm = new Uint8Array(readFileSync(wasmPath));
const info = validateAndInspect(wasm);
const llvm = JSON.parse(readFileSync(llvmReportPath, "utf8"));
const negative = readFileSync(negativePath, "utf8");
if (info.rawMem1ImportIdx < 0 || info.importedMemCount !== 1) {
  throw new Error("marked module did not preserve #92 private memory 0 + raw GuestVA memory 1 contract");
}
if (info.stats.mem0Ops < 1 || info.stats.mem1Loads < 1 || info.stats.mem1Stores < 1) {
  throw new Error(`missing memory operation classes: ${JSON.stringify(info.stats)}`);
}
if (llvm.guest_pointer_bits !== 64 || llvm.totals.private_loads < 1 ||
    llvm.totals.private_stores < 1 || llvm.totals.guest_loads < 1 ||
    llvm.totals.guest_stores < 1 ||
    llvm.totals.guest_f32_loads !== 1 || llvm.totals.guest_f64_loads !== 1 ||
    llvm.totals.guest_f32_stores !== 1 || llvm.totals.guest_f64_stores !== 1 ||
    llvm.totals.private_loads_of_64bit_guest_pointer_fields < 1 ||
    llvm.totals.guest_geps < 1 || llvm.totals.guest_phi_merges < 1 ||
    llvm.totals.guest_select_merges < 1 ||
    llvm.totals.calls_with_guest_args < 1) {
  throw new Error(`provenance coverage incomplete: ${JSON.stringify(llvm.totals)}`);
}
const negativeMatch = negative.match(/KWFEX_GUESTVA_REJECT ([A-Z_]+)/);
if (!negativeMatch || !/^(AMBIGUOUS_PRIVATE_GUEST_ADDRESS_SPACE_CAST|UNROOTED_INTEGER_TO_GUEST_POINTER)$/.test(negativeMatch[1])) {
  throw new Error("ambiguous private/GuestVA merge was not rejected by the LLVM frontend");
}

const wat = readFileSync(watPath, "utf8");
const sha256 = createHash("sha256").update(wasm).digest("hex");
const result = {
  schema: "kwfex.guestva-marked-wasm.v1",
  source: "guestva_frontend_case.c",
  pass: "KwfexGuestVaFrontend / kwfex-guestva-lower",
  reference: {
    pr: 92,
    commit: "0edab6353ebd22477ebb108de4b6d5d0e436b138",
    marker_import: "kwfex_guestva_raw.mem",
    private_memory_index: 0,
    guestva_memory_index: 1,
    guestva_address_bits: 64,
  },
  marked_wasm: {
    bytes: wasm.byteLength,
    sha256,
    memory0_private_ops: info.stats.mem0Ops,
    memory1_guest_loads: info.stats.mem1Loads,
    memory1_guest_stores: info.stats.mem1Stores,
    imported_guestva_memory_count: info.importedMemCount,
  },
  provenance: llvm,
  rejected_diagnostics: [
    `${negativeMatch[1]}: private AS0 pointer merged into GuestVA AS1 without discriminator`,
  ],
  wat_has_private_memory_and_guestva_accesses:
    wat.includes("memory") && /i(?:32|64)\.(?:load|store)/.test(wat),
};
if (!result.wat_has_private_memory_and_guestva_accesses)
  throw new Error("WAT did not contain the expected memory and scalar operations");
if (!wat.includes("f32.reinterpret_i32") || !wat.includes("f64.reinterpret_i64"))
  throw new Error("FP GuestVA integer markers lost their IEEE-754 bitcasts");

writeFileSync(outputPath, `${JSON.stringify(result, null, 2)}\n`);
console.log(`GUESTVA_FRONTEND_MARKED_WASM=PASS private_ops=${info.stats.mem0Ops} guest_loads=${info.stats.mem1Loads} guest_stores=${info.stats.mem1Stores} pointer_bits=64 sha256=${sha256}`);
console.log(`GUESTVA_FP_BITCAST_MARKERS=PASS f32_loads=${llvm.totals.guest_f32_loads} f64_loads=${llvm.totals.guest_f64_loads} f32_stores=${llvm.totals.guest_f32_stores} f64_stores=${llvm.totals.guest_f64_stores}`);
console.log("GUESTVA_AMBIGUOUS_MERGE_REJECT=PASS");
