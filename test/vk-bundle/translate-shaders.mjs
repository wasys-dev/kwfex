import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { loadVkShader } from "../../vendor/unkernel/js/core/vk-shader.ts";

const [nagaArg, vertexArg, fragmentArg, outputArg] = process.argv.slice(2);
if (!nagaArg || !vertexArg || !fragmentArg || !outputArg) {
	throw new Error("usage: translate-shaders.mjs NAGA_WASM VERT_SPV FRAG_SPV OUTPUT_JSON");
}

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const nagaPath = resolve(nagaArg);
const translator = await loadVkShader(pathToFileURL(nagaPath));
const inputs = [
	{ stage: "vertex", path: resolve(vertexArg) },
	{ stage: "fragment", path: resolve(fragmentArg) },
];
const shaders = inputs.map(({ stage, path }) => {
	const bytes = readFileSync(path);
	const result = translator.translate(new Uint8Array(bytes), {
		stage,
		entryPoint: "main",
		pushGroup: 0,
	});
	if (typeof result.wgsl !== "string" || result.wgsl.trim().length === 0) {
		throw new Error(`${stage} SPIR-V translated to empty WGSL`);
	}
	return {
		stage,
		entryPoint: result.entryPoint,
		spvSha256: sha256(bytes),
		wgslSha256: sha256(Buffer.from(result.wgsl)),
		wgsl: result.wgsl,
	};
});

const result = {
	translator: "pithings/unkernel vk/naga",
	translatorCommit: "3aa13b15fb25da369d3ce861cd1b6f6ae491624d",
	refusals: 0,
	shaders,
};
writeFileSync(resolve(outputArg), `${JSON.stringify(result, null, 2)}\n`);
console.log(`VK_WGSL_TRANSLATIONS=${shaders.length}`);
for (const shader of shaders) console.log(`VK_WGSL_${shader.stage.toUpperCase()}_SHA256=${shader.wgslSha256}`);
