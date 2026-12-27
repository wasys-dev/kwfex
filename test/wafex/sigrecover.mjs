// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';

const {OUT, UNKERNEL, WAFEX_CPU} = process.env;
const externalProfile = process.env.WAFEX_COMPILER_PROFILE ?? 'strict';
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const {Kernel} = await import(pathToFileURL(UNKERNEL + '/js/core/kernel.ts'));
const {createKernel} = await import(pathToFileURL(UNKERNEL + '/js/node.ts'));
const {createSnapshotCompiler} = await import(pathToFileURL(WAFEX_CPU + '/snapshot-compiler.mjs'));
const snapshotBlock = await import(pathToFileURL(WAFEX_CPU + '/snapshot-block.mjs'));
const {createWafexHostRuntime} = await import(new URL('../../backends/wafex/js/host.mjs', import.meta.url));

function readUleb(bytes, pos) {
	let value = 0n;
	let shift = 0n;
	for (;;) {
		assert(pos < bytes.length, 'truncated Wasm ULEB');
		const byte = bytes[pos++];
		value |= BigInt(byte & 0x7f) << shift;
		if (!(byte & 0x80)) return [value, pos];
		shift += 7n;
		assert(shift < 70n, 'oversized Wasm ULEB');
	}
}

function wasmImportTypes(bytes) {
	assert.deepEqual([...bytes.subarray(0, 8)], [0, 97, 115, 109, 1, 0, 0, 0]);
	const types = [];
	let imports = [];
	let pos = 8;
	const nameAt = start => {
		let [size, next] = readUleb(bytes, start);
		size = Number(size);
		const end = next + size;
		assert(end <= bytes.length, 'truncated Wasm name');
		return [new TextDecoder().decode(bytes.subarray(next, end)), end];
	};
	const skipLimits = start => {
		let [flags, next] = readUleb(bytes, start);
		let [min, afterMin] = readUleb(bytes, next);
		if (flags & 1n) [, afterMin] = readUleb(bytes, afterMin);
		return afterMin;
	};
	while (pos < bytes.length) {
		const id = bytes[pos++];
		let [size, body] = readUleb(bytes, pos);
		const end = body + Number(size);
		assert(end <= bytes.length, 'truncated Wasm section');
		pos = end;
		if (id === 1) {
			let [count, cursor] = readUleb(bytes, body);
			for (let i = 0; i < Number(count); ++i) {
				assert.equal(bytes[cursor++], 0x60, 'non-function type in type section');
				let [params, next] = readUleb(bytes, cursor);
				cursor = next;
				const paramTypes = [...bytes.subarray(cursor, cursor + Number(params))];
				cursor += Number(params);
				let [results, afterResults] = readUleb(bytes, cursor);
				cursor = afterResults;
				const resultTypes = [...bytes.subarray(cursor, cursor + Number(results))];
				cursor += Number(results);
				types.push({params: paramTypes, results: resultTypes});
			}
			assert.equal(cursor, end, 'unexpected trailing type-section bytes');
		} else if (id === 2) {
			let [count, cursor] = readUleb(bytes, body);
			for (let i = 0; i < Number(count); ++i) {
				let module, name;
				[module, cursor] = nameAt(cursor);
				[name, cursor] = nameAt(cursor);
				const kind = bytes[cursor++];
				let typeIndex = null;
				if (kind === 0) {
					let [n, next] = readUleb(bytes, cursor);
					typeIndex = Number(n);
					cursor = next;
				} else if (kind === 1) {
					++cursor;
					cursor = skipLimits(cursor);
				} else if (kind === 2) {
					cursor = skipLimits(cursor);
				} else if (kind === 3) {
					cursor += 2;
				} else if (kind === 4) {
					++cursor;
					[, cursor] = readUleb(bytes, cursor);
				} else {
					throw Error(`unknown Wasm import kind ${kind}`);
				}
				imports.push({module, name, kind, typeIndex});
			}
			assert.equal(cursor, end, 'unexpected trailing import-section bytes');
		}
	}
	return imports.map(item => ({...item, type: item.kind === 0 ? types[item.typeIndex] : undefined}));
}

const kernelBytes = readFileSync(OUT + '/kernel.wasm');
const initrd = readFileSync(OUT + '/init.cpio');
const compilerBytes = readFileSync(WAFEX_CPU + '/compiler.wasm');
const imports = wasmImportTypes(kernelBytes);
const compileImport = imports.find(x => x.module === 'unkernel' && x.name === 'kw_host_jit_compile');
const freeImport = imports.find(x => x.module === 'unkernel' && x.name === 'kw_host_jit_free');
assert.equal(compileImport?.kind, 0, 'stock compile import missing');
assert.deepEqual(compileImport.type, {params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f]});
assert.equal(freeImport?.kind, 0, 'stock free import missing');
assert.deepEqual(freeImport.type, {params: [0x7f], results: []}, 'kw_host_jit_free must be (i32) -> ()');
assert(!imports.some(x => x.module === 'kwfex' || x.module === 'kwfex_test'));

const compiler = createSnapshotCompiler(new WebAssembly.Module(compilerBytes), {
	dispatch: true,
	memoryProvider: 'external',
	externalProfile,
});
const trace = [];
let memory;
let kernel;
let backendStatsAddress;
let kernelExports;
let serial = '';
const hostRuntime = await createWafexHostRuntime(() => kernel?.exports, {
	general: externalProfile === 'general',
	snapshotBlock,
	memory: () => memory,
});
const originalImports = Kernel.prototype.imports;
Kernel.prototype.imports = function () {
	const savedLog = this.log;
	this.log = line => {
		if (line !== '[host] warning: unresolved imports: wafex.compile_snapshot') savedLog(line);
	};
	let all;
	try {
		all = originalImports.call(this);
	} finally {
		this.log = savedLog;
	}
	kernel = this;
	memory = all.env.memory;
	Object.assign(all.unkernel, hostRuntime.imports);
	all.wafex = {
		compile_snapshot: (pc, inputAddress, inputLength, countAddress,
				outputAddress, outputCapacity, maxInstructions) => {
		const input = Buffer.from(new Uint8Array(memory.buffer, Number(inputAddress), inputLength));
		let result;
		try {
			result = compiler.compile(pc, input, Math.min(32, maxInstructions), memory.buffer.byteLength / 65536);
		} catch (error) {
			throw new Error(`wafex at ${pc.toString(16)} ${input.subarray(0, 16).toString('hex')}: ${String(error)}`);
		}
		if (result.needPage !== undefined) return -1;
		if (result.block.length > outputCapacity)
			throw new Error(`compiled block ${result.block.length} exceeds ${outputCapacity}`);
		new Uint8Array(memory.buffer, Number(outputAddress), result.block.length).set(result.block);
		new DataView(memory.buffer).setUint32(Number(countAddress), result.telemetry.decoded, true);
		trace.push({pc: pc.toString(16), bytes: inputLength, instructions: result.telemetry.decoded});
		kernelExports ??= this.exports;
		backendStatsAddress ??= Number(this.exports.kwfex_backend_test_stats());
		return result.block.length;
		},
	};
	return all;
};

const vm = await createKernel({
	kernel: kernelBytes,
	initrd,
	cmdline: 'console=hvc0 rdinit=/init',
	memoryMiB: 256,
	net: false,
	vsock: false,
	jit: true,
	onOutput: chunk => { serial += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString(); },
	log: line => console.error(line),
});
const exit = await vm.exited;
compiler.close();
writeFileSync(OUT + '/sigrecover.serial', serial);

assert.equal(exit.reason, 'halt', serial.slice(-500));
assert.equal(exit.code, 0);
assert.equal(serial.match(/SIGRECOVER_PASS/g)?.length ?? 0, 1, serial.slice(-500));
assert.equal(serial.match(/CPU_PASS/g)?.length ?? 0, 1, serial.slice(-500));
assert.match(serial, /Power down/);
assert(kernel?.exports, 'kernel exports unavailable after boot');
kernelExports = kernel.exports;
backendStatsAddress = Number(kernelExports.kwfex_backend_test_stats());
const slotStatsAddress = Number(kernelExports.kwfex_backend_test_slot_stats());
const gpNegotiation = kernelExports.kwfex_backend_test_gp_negotiation();
assert.equal(gpNegotiation, 7);
const [runs, installs, frees, liveSlots, retiredInstructions, gpEvents] =
	Array.from(new BigUint64Array(memory.buffer, backendStatsAddress, 6), Number);
const [managerActive, managerInstalled, managerReleased] =
	Array.from(new BigUint64Array(memory.buffer, slotStatsAddress, 3), Number);
assert(runs > 0);
assert(trace.length > 0);
assert.equal(installs, frees);
assert.equal(installs, managerInstalled);
assert.equal(frees, managerReleased);
assert.equal(liveSlots, 0);
assert.equal(managerActive, 0);
assert.equal(gpEvents, 1);
const host = hostRuntime.getHost();
host.assertShutdown();
const hostStats = host.stats();
assert.equal(hostStats.installs, hostStats.releases);
assert.equal(hostStats.installs, installs);
assert.equal(host.live.size, 0);

const linkMap = readFileSync(OUT + '/link.map', 'utf8');
assert(!linkMap.includes('__wrap_kw_x86_run'));
assert(!linkMap.includes('__real_kw_x86_run'));
const legacyZigEntries = linkMap.split(/\r?\n/).filter(line => line.includes('/src/x86/'));
assert.equal(legacyZigEntries.length, 0, 'legacy Zig x86 code must not be linked');
assert.match(linkMap, /cpu_backend\.o:\(kw_x86_run\)/);
const record = {
	kernel: sha(kernelBytes),
	initrd: sha(initrd),
	compiler: sha(compilerBytes),
	stockAbi: {
		compile: compileImport.type,
		free: freeImport.type,
	},
	standardMuslSigaction: true,
	gpNegotiation,
	backendRuns: runs,
	installs,
	frees,
	activeSlots: managerActive,
	hostStats,
	retiredInstructions,
	gpEvents,
	retired_zig: legacyZigEntries.length,
	traceCount: trace.length,
	exit,
};
writeFileSync(OUT + '/sigrecover.json', JSON.stringify(record, null, 2));
console.log(record);
