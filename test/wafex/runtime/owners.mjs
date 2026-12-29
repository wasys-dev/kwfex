// SPDX-License-Identifier: MIT
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createSlotHost as bind} from '../../../backends/wafex/wasm/slot_host.mjs';
import {createExecution as run} from '../../../backends/wafex/wasm/execution.mjs';
export {checkRuntime} from '../../../backends/wafex/wasm/execution.mjs';
export {createColdBridge} from '../../../backends/wafex/wasm/cir-bridge.mjs';

if (!process.env.WAFEX_RUNTIME_DIR) throw Error('set WAFEX_RUNTIME_DIR to the pinned wafex/runtime directory');
const load = name => import(pathToFileURL(resolve(process.env.WAFEX_RUNTIME_DIR, name + '.mjs')));
const policy = await load('snapshot-reuse');
export const {createCirMemo} = policy;
export const {createBoundedModuleReuse} = await load('bounded-module-reuse');
export const {inspectInstanceReuse} = await load('instance-reuse');
export const {createMemoryBlockInstantiator, instantiateMemoryBlock} = await load('snapshot-block');
export function createSlotHost(options) {
  return bind({...options, createReuse:policy.createReuse});
}
export function createExecution(mode, compiler, createImports, memory, kernelExports, memoPolicy) {
  return run(mode, compiler, createImports, memory, kernelExports, memoPolicy, policy);
}
