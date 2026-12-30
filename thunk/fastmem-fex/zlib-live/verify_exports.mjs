// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

for (const [width, path] of [['32', process.argv[2]], ['64', process.argv[3]]]) {
  assert.ok(path, `kernel${width} path missing`);
  const module = new WebAssembly.Module(readFileSync(path));
  const names = new Set(WebAssembly.Module.exports(module).map((entry) => entry.name));
  for (const symbol of [
    'kwfex_gva_copy_from_v1',
    'kwfex_gva_check_write_v1',
    'kwfex_gva_copy_to_v1',
    'kwfex_gva_load_u64_v1',
    'kwfex_gva_last_status_v1',
    'kwfex_gva_external_stage_v1',
  ])
    assert.ok(names.has(symbol), `kernel${width} missing live MM export ${symbol}`);
  console.log(`KWFEX_ZLIB_LIVE_EXPORTS_PASS width=${width} count=6`);
}
