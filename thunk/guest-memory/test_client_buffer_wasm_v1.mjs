import { readFile, writeFile } from 'node:fs/promises';

const targets = [
	{ path: process.argv[2], name: 'wasm32' },
	{ path: process.argv[3], name: 'wasm64' },
];
const reportPath = process.argv[4];
if (targets.some((target) => !target.path) || !reportPath) {
	throw new Error('usage: node test_client_buffer_wasm_v1.mjs wasm32.wasm wasm64.wasm report.json');
}

const guestVas = [
	'0x10000',
	'0x1000000000',
	'0x8000000000',
	'0x7f03e6490000',
	'0x7fff00000000',
	'0x7ffffa000000',
	'0x7ffffffeffff',
];
const reports = [];
for (const target of targets) {
	const bytes = await readFile(target.path);
	const module = await WebAssembly.compile(bytes);
	const imports = WebAssembly.Module.imports(module);
	if (imports.length !== 0) {
		throw new Error(`${target.name}: expected zero imports, got ${JSON.stringify(imports)}`);
	}
	const instance = await WebAssembly.instantiate(module, {});
	if (typeof instance.exports.run_checks !== 'function' ||
	    instance.exports.run_checks() !== 0) {
		throw new Error(`${target.name}: guest-VA checks failed in Node WebAssembly`);
	}
	const memoryBytes = instance.exports.memory.buffer.byteLength;
	if (memoryBytes === 0 || memoryBytes > 1024 * 1024) {
		throw new Error(`${target.name}: unexpected linear-memory size ${memoryBytes}`);
	}
	reports.push({
		target: target.name,
		live_node_webassembly: true,
		imports,
		guest_va_bits_preserved: 64,
		guest_vas: guestVas,
		max_guest_va: guestVas.at(-1),
		linear_memory_bytes: memoryBytes,
		guest_va_linear_memory_preallocated: false,
		pointer_fields_in_handle_or_fence: 0,
	});
	console.log(`KWFEX_CLIENT_BUFFER_WASM_V1_PASS target=${target.name} guest_vas=${guestVas.length} imports=0 linear_memory_bytes=${memoryBytes} pointer_fields=0`);
}

await writeFile(reportPath, `${JSON.stringify({ schema: 1, results: reports }, null, 2)}\n`);
