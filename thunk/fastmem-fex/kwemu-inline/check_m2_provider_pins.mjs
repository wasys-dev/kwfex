#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Check checked-in pins only; CI verifies the downloaded artifact and runs Wasm.
import { readFileSync } from 'node:fs';

const read = path => readFileSync(path, 'utf8');
function one(text, pattern, label) {
  const matches = [...text.matchAll(pattern)];
  if (matches.length !== 1) throw new Error(`${label}: expected one match, found ${matches.length}`);
  return matches[0];
}
function equal(actual, expected, label) {
  if (actual !== expected) throw new Error(`${label}: expected ${expected}, got ${actual}`);
}
try {
  const workflow = read('.github/workflows/thunk-fastmem-kwemu-inline.yml');
  const host = read('thunk/fastmem-fex/kwemu-inline/host_dispatch.mjs');
  const verifier = read('thunk/fastmem-fex/kwemu-inline/verify_m2_freetype_live.mjs');
  const pin = (key, format) => {
    const line = one(workflow, new RegExp(`^[ \\t]*${key}[ \\t]*:[^\\r\\n]*$`, 'gm'), key)[0];
    return one(line, new RegExp(`:[ \\t]*(['"]?)(${format})\\1[ \\t]*(?:#.*)?$`, 'g'), key)[2];
  };
  const run = pin('M2_RUN_PIN', '[1-9][0-9]*');
  const head = pin('M2_HEAD_PIN', '[0-9a-f]{40}');
  const id = pin('M2_ARTIFACT_ID', '[1-9][0-9]*');
  pin('M2_ARTIFACT_NAME', 'kwfex-z3-m2-freetype-live-bundle-[0-9a-f]{40}');
  const digest = pin('M2_ARTIFACT_DIGEST', 'sha256:[0-9a-f]{64}').slice(7);
  const wasm = one(workflow, /(?:^|\n)[ \t]*([0-9a-f]{64})[ \t]+\*?m2_ft_real_w64\.wasm[ \t]*\r?$/gm,
    'workflow Wasm digest')[1];
  const hostSha = one(host, /\bconst\s+m2FreeTypeExpectedModuleSha256\s*=\s*['"]([0-9a-f]{64})['"]/g,
    'host Wasm digest')[1];
  equal(hostSha, wasm, 'host/workflow Wasm digest');
  const source = one(verifier, /\bsource\s*:\s*\{([^{}]*)\}/g, 'verifier source')[1];
  const sourcePin = key => one(source, new RegExp(`\\b${key}\\s*:\\s*['"]([^'"]+)['"]`, 'g'), key)[1];
  for (const [key, expected] of Object.entries({ z3Run: run, z3Head: head, z3ArtifactId: id, z3ArtifactSha256: digest })) {
    equal(sourcePin(key), expected, `verifier ${key}`);
  }
  const verifierSha = one(verifier, /\bassert\.equal\(\s*summaryModuleSha256\s*,\s*['"]([0-9a-f]{64})['"]/g,
    'verifier Wasm digest')[1];
  equal(verifierSha, wasm, 'verifier/workflow Wasm digest');
  console.log(`M2 provider pins match: run=${run} artifact=${id} module=${wasm}`);
} catch (error) {
  console.error(`M2 provider pin check failed: ${error.message}`);
  process.exitCode = 1;
}
