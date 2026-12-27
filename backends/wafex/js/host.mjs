// SPDX-License-Identifier: MIT
// Stable import path for existing kwfex callers; implementation and table
// index handling live in the production multi-slot binder.
export {
  collectExternalRuntimeExports,
  createSlotHost,
  createWafexHostRuntime,
} from '../wasm/slot_host.mjs';
