// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';

const {OUT, UNKERNEL, WAFEX_CPU, BUSYBOX = '/usr/bin/busybox'} = process.env;
const backendOut = process.env.WAFEX_BACKEND_OUT ?? OUT;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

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
	const imports = [];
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
		[, next] = readUleb(bytes, next);
		if (flags & 1n) [, next] = readUleb(bytes, next);
		return next;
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
					let [index, next] = readUleb(bytes, cursor);
					typeIndex = Number(index);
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

const {Kernel} = await import(pathToFileURL(UNKERNEL + '/js/core/kernel.ts'));
const {createKernel} = await import(pathToFileURL(UNKERNEL + '/js/node.ts'));
const {createSnapshotCompiler} = await import(pathToFileURL(WAFEX_CPU + '/snapshot-compiler.mjs'));
const snapshotBlock = await import(pathToFileURL(WAFEX_CPU + '/snapshot-block.mjs'));
const {createWafexHostRuntime} = await import(new URL('../../backends/wafex/js/host.mjs', import.meta.url));
const {createSlotHost} = await import(new URL('../../backends/wafex/wasm/slot_host.mjs', import.meta.url));
const compilerBytes = readFileSync(WAFEX_CPU + '/compiler.wasm');
const kernelBytes = readFileSync(backendOut + '/kernel.wasm');
const busyboxBytes = readFileSync(BUSYBOX);
const imports = wasmImportTypes(kernelBytes);
const compileImport = imports.find(x => x.module === 'unkernel' && x.name === 'kw_host_jit_compile');
const freeImport = imports.find(x => x.module === 'unkernel' && x.name === 'kw_host_jit_free');
assert.equal(compileImport?.kind, 0, 'stock compile import missing');
assert.deepEqual(compileImport.type, {params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f]});
assert.equal(freeImport?.kind, 0, 'stock free import missing');
assert.deepEqual(freeImport.type, {params: [0x7f], results: []}, 'kw_host_jit_free must be (i32) -> ()');
const table32 = new WebAssembly.Table({initial: 1, element: 'anyfunc', index: 'i32'});
const table32TrapModule = new WebAssembly.Module(Uint8Array.from([
	0, 97, 115, 109, 1, 0, 0, 0,
	1, 5, 1, 0x60, 0, 1, 0x7f,
	3, 2, 1, 0,
	7, 5, 1, 1, 0x66, 0, 0,
	10, 6, 1, 4, 0, 0x41, 0, 0x0b,
]));
const table32Trap = new WebAssembly.Instance(table32TrapModule).exports.f;
table32.set(0, table32Trap);
const table32Host = createSlotHost({
	table: table32,
	memory: new WebAssembly.Memory({initial: 1}),
	instantiateMemoryBlock: () => { throw Error('unexpected table32 compile'); },
	slotFns: [0],
});
assert.equal(table32Host.imports.kw_host_jit_free(0), undefined);
assert.equal(table32Host.stats().freeIdempotent, 1);
assert.equal(table32.get(0), table32Trap);
const cases = [
	{applet: 'sort', dir: 'sort'},
	{applet: 'sha256sum', dir: 'sha256sum'},
];

for (const test of cases) {
	const want = readFileSync(`${OUT}/native-${test.dir}.stdout`, 'utf8');
	const initrd = readFileSync(`${OUT}/initrd-${test.dir}.cpio`);
	const compiler = createSnapshotCompiler(new WebAssembly.Module(compilerBytes), {
		dispatch: true,
		memoryProvider: 'external',
		externalProfile: 'general',
	});
	let memory;
	let kernel;
	let statsAddress;
	const trace = [];
	let serial = '';
	const hostRuntime = await createWafexHostRuntime(() => kernel?.exports, {
		general: true,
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
				trace.push({pc: pc.toString(16), instructions: result.telemetry.decoded});
				statsAddress ??= Number(this.exports.kwfex_backend_test_stats());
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
	Kernel.prototype.imports = originalImports;
	writeFileSync(`${OUT}/busybox-${test.dir}.serial`, serial);

	assert.equal(exit.reason, 'halt', serial.slice(-600));
	assert.equal(exit.code, 0);
	assert.match(serial, /Power down/);
	assert.match(serial, /CPU_PASS/);
	assert(!serial.includes('CPU_FAIL'));
	const normalizedSerial = serial.replaceAll('\r\n', '\n');
	const startMarker = 'BB_STDOUT_BEGIN\n';
	const endMarker = 'BB_STDOUT_END\n';
	const start = normalizedSerial.indexOf(startMarker);
	const end = normalizedSerial.indexOf(endMarker, start + startMarker.length);
	assert(start >= 0 && end >= 0, `missing output markers for ${test.applet}`);
	const actual = normalizedSerial.slice(start + startMarker.length, end);
	assert.equal(actual, want, `${test.applet} stdout differs from native BusyBox`);
	assert(kernel?.exports && memory, 'kernel test exports unavailable');
	const exports = kernel.exports;
	const stats = Array.from(new BigUint64Array(memory.buffer, Number(exports.kwfex_backend_test_stats()), 6), Number);
	const [runs, installs, releases, activeSlots, retiredInstructions] = stats;
	const mode0Cache = Number(exports.kwfex_backend_mode0_cache_enabled());
	const externalFlushes = Number(exports.kwfex_backend_test_external_flush_count());
	const manager = Array.from(new BigUint64Array(memory.buffer, Number(exports.kwfex_backend_test_slot_stats()), 3), Number);
	const slotCapacity = Number(exports.kwfex_slot_capacity());
	assert(runs > 0 && trace.length > 0);
	assert.equal(slotCapacity, 16384);
	assert.equal(installs, releases);
	assert.equal(manager[0], 0);
	assert.equal(manager[1], installs);
	assert.equal(manager[2], releases);
	assert.equal(activeSlots, 0);
	assert.equal(mode0Cache, 0);
	assert(externalFlushes > 0, 'Wafex ExternalGuestMemory flush hook did not run');
	const host = hostRuntime.getHost();
	host.assertShutdown();
	const hostStats = host.stats();
	assert.equal(hostStats.installs, hostStats.releases);
	assert.equal(hostStats.installs, installs);
	assert.equal(host.live.size, 0);
	const linkMap = readFileSync(`${backendOut}/link.map`, 'utf8');
	assert(!linkMap.includes('__wrap_kw_x86_run'));
	assert(!linkMap.includes('__real_kw_x86_run'));
	const legacyZigEntries = linkMap.split(/\r?\n/).filter(line => line.includes('/src/x86/'));
	assert.equal(legacyZigEntries.length, 0, 'legacy Zig x86 code must not be linked');
	assert.match(linkMap, /cpu_backend\.o:\(kw_x86_run\)/);
	const record = {
		applet: test.applet,
		argv0: 'busybox',
		busybox: sha(busyboxBytes),
		kernel: sha(kernelBytes),
		initrd: sha(initrd),
		compiler: sha(compilerBytes),
		stockAbi: {compile: compileImport.type, free: freeImport.type},
		mode0Cache,
		externalFlushes,
		table32Probe: true,
		slotCapacity,
		stdout: actual,
		stdoutSha256: sha(Buffer.from(actual)),
		backendRuns: runs,
		installs,
		releases,
		activeSlots,
		retiredInstructions,
		retired_zig: legacyZigEntries.length,
		traceCount: trace.length,
		hostStats,
		exit,
	};
	writeFileSync(`${OUT}/busybox-${test.dir}.json`, JSON.stringify(record, null, 2));
	console.log(record);
}
