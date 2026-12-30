// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const required = [
  'kwfex_gva_load_u8_v1',
  'kwfex_gva_load_u16_v1',
  'kwfex_gva_load_u32_v1',
  'kwfex_gva_load_u64_v1',
  'kwfex_gva_store_u8_v1',
  'kwfex_gva_store_u16_v1',
  'kwfex_gva_store_u32_v1',
  'kwfex_gva_store_u64_v1',
  'kwfex_gva_last_status_v1',
  'kwfex_gva_copy_to_v1',
  'kwfex_gva_external_stage_v1',
];

for (const [width, path] of [['32', process.argv[2]], ['64', process.argv[3]]]) {
  assert.ok(path, `missing kernel${width}.wasm path`);
  const module = new WebAssembly.Module(readFileSync(path));
  const exports = new Set(WebAssembly.Module.exports(module).map((item) => item.name));
  const missing = required.filter((name) => !exports.has(name));
  assert.deepEqual(missing, [], `kernel${width}.wasm missing GuestVA exports`);
  console.log(`KWFEX_FT_RESOLVER_EXPORTS_PASS width=${width} count=${required.length}`);
}
