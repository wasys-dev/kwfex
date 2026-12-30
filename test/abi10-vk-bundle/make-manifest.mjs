// SPDX-License-Identifier: MIT
// Assemble a deterministic ABI 10 bundle inventory and the Z2 shared contract.
import { createHash } from "node:crypto";
import { createReadStream, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";

const [bundleArg, upstreamArg, cpuArg, z2Arg] = process.argv.slice(2);
if (!bundleArg || !upstreamArg || !cpuArg || !z2Arg) {
	throw new Error("usage: make-manifest.mjs BUNDLE_DIR UPSTREAM_DIR CPU_ARTIFACT_DIR Z2_CONTRACT_DIR");
}

const bundle = resolve(bundleArg);
const upstream = resolve(upstreamArg);
const cpuDir = resolve(cpuArg);
const z2Dir = resolve(z2Arg);
const z2 = await import(pathToFileURL(join(z2Dir, "abi10-dxvk-manifest.mjs")).href);
const pin = "242405bba3ba617b63044c03e6d7d8ce53bf82f1";
const cpu32Sha = "c5bf429f51d364ff06f456711b32835fe8cc2e3f511d8b289a854127bfce28e3";
const cpu64Sha = "53248a26bacc7b4e092c6427e14d12576c1f1004ee254fb62764f13add5b429c";
const cpuArtifactDigest = "sha256:f302c6899311a11e33244b1fa8fdf54877a7a2d006a8ceb03950fb6641d283af";
const dxvkSha = "8d1a3c912761b450c879f98478ae64f6f6639e40ce6848170a0f6b8596fd53c6";
async function sha256(path) {
	const hash = createHash("sha256");
	for await (const chunk of createReadStream(path)) hash.update(chunk);
	return hash.digest("hex");
}
const cpuBuildText = readFileSync(join(cpuDir, "build.txt"), "utf8");
for (const line of [`unkernel=${pin}`, "profile=up", "abi=10"]) {
	if (!cpuBuildText.split(/\r?\n/).includes(line)) throw new Error(`CPU artifact provenance missing ${line}`);
}

if (await sha256(join(cpuDir, "kernel32.wasm")) !== cpu32Sha || await sha256(join(cpuDir, "kernel64.wasm")) !== cpu64Sha) {
	throw new Error("Desktop ABI 10 kernel component SHA-256 mismatch");
}

const icdSourcePath = join(upstream, "vk/icd/icd.c");
const icdSource = readFileSync(icdSourcePath, "utf8");
const vkDocPath = join(upstream, ".agents/vk.md");
const vkDoc = readFileSync(vkDocPath, "utf8");
const loaderManifest = JSON.parse(readFileSync(join(bundle, "components/kw_icd.json"), "utf8"));
if (!icdSource.includes("VK_MAKE_VERSION(1, 2, 314)")) throw new Error("pinned ICD source API version not found");
if (loaderManifest.ICD?.api_version !== "1.0.314") throw new Error("kw_icd.json API version changed");
if (!icdSource.includes("vkGetBufferDeviceAddress: buffer device addresses are unsupported (bufferDeviceAddress is false): returning 0")) {
	throw new Error("pinned ICD bufferDeviceAddress limitation is not documented in source");
}
		if (icdSource.includes("VK_KHR_SYNCHRONIZATION_2_EXTENSION_NAME")) {
	throw new Error("synchronization2 appeared in the pinned ICD extension table; update the report from source");
}
if (!icdSource.includes("f->fillModeNonSolid = 1;") ||
    !icdSource.includes("if (dxvk) {") ||
    !icdSource.includes("f->geometryShader = 1;") ||
    !icdSource.includes("f->tessellationShader = 1;")) {
	throw new Error("pinned ICD feature gate changed; do not publish a stale feature report");
}

const elfText = readFileSync(join(bundle, "components/libvulkan_kw.elf.txt"), "utf8");
const dtNeeded = [...elfText.matchAll(/Shared library: \[([^\]]+)\]/g)].map((m) => m[1]).sort();
if (!dtNeeded.length) throw new Error("readelf DT_NEEDED evidence is missing");
const hostRuntimeSourceSha = readFileSync(join(bundle, "host-runtime-source.sha256"), "utf8").trim();
if (!/^[0-9a-f]{64}$/.test(hostRuntimeSourceSha)) throw new Error("invalid pinned host source archive digest");

const asset = (path, extra = {}) => ({ path, abi: 10, ...extra });
const assets = {
	kernel: asset("components/unkernel.wasm", { unkernelPin: pin, memory: "wasm32" }),
	naga: asset("components/kwvk-naga.wasm", { unkernelPin: pin }),
	debianErofs: asset("components/debian.erofs", { unkernelPin: pin }),
	wineData: asset("components/wine-data.img", { unkernelPin: pin, flavour: "wow64" }),
	wineOpt: asset("components/wine-opt.ext4", { unkernelPin: pin, flavour: "wow64", dxvkVersion: "1.10.3" }),
	icd: asset("components/libvulkan_kw.so", { arch: "x86_64", loaderManifest: "components/kw_icd.json" }),
};
const requiredPaths = [
	"components/unkernel.wasm", "components/kwvk-naga.wasm", "components/libvulkan_kw.so",
	"components/kw_icd.json", "components/libvulkan_kw-arm64.so", "components/kw_icd-arm64.json",
	"components/debian.erofs", "components/wine-data.img", "components/wine-opt.ext4",
	"components/kwd3d-x86_64.exe", "components/libvulkan_kw.elf.txt",
	"cpu/kernel32.wasm", "cpu/kernel64.wasm", "cpu/build.txt", "cpu/kernel.txt", "cpu/kw_emu.h",
];
const files = [];
async function walk(dir) {
	for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
		const path = join(dir, entry.name);
		if (entry.isSymbolicLink()) throw new Error(`bundle contains a symlink: ${relative(bundle, path)}`);
		if (entry.isDirectory()) await walk(path);
		else if (entry.isFile()) {
			const relativePath = relative(bundle, path).split(sep).join("/");
			files.push({ path: relativePath, sizeBytes: statSync(path).size, sha256: await sha256(path) });
		}
	}
}
await walk(bundle);
for (const path of requiredPaths) if (!files.some((f) => f.path === path)) throw new Error(`bundle component missing: ${path}`);
const componentByPath = new Map(files.map((entry) => [entry.path, entry]));
for (const [key, entry] of Object.entries(assets)) {
	const component = componentByPath.get(entry.path);
	if (!component) throw new Error(`manifest asset is missing from component inventory: ${key}`);
	entry.sha256 = component.sha256;
	entry.sizeBytes = component.sizeBytes;
}
if (componentByPath.get("components/host-runtime-source.tar.gz")?.sha256 !== hostRuntimeSourceSha) {
	throw new Error("pinned host source archive digest does not match its component bytes");
}

const manifest = {
	schemaVersion: 1,
	abi: 10,
	unkernelPin: pin,
	guestArch: "x86_64",
	arch: "x86_64",
	flavour: "wow64",
	dxvkVersion: "1.10.3",
	dxvkSha256: dxvkSha,
	cpuArtifact: {
		pr: "wasys-dev/kwfex#86",
		sha: "7ea1185f44b91742163440ef03e5a167420c6adb",
		runId: 52771126678,
		artifactId: 18250663215,
		artifactName: "upstream-up-abi10-88dec7f9462a11f0c409580692f0da9c74d1cb9a",
		artifactDigest: cpuArtifactDigest,
		profile: "up",
		abi: 10,
		unkernelPin: pin,
		kernel32Sha256: cpu32Sha,
		kernel64Sha256: cpu64Sha,
	},
	assets,
	components: files,
	elf: {
		path: "components/libvulkan_kw.so",
		class: "ELF64",
		machine: "x86-64",
		dtNeeded,
		readelfEvidence: "components/libvulkan_kw.elf.txt",
	},
	icdFeatureReport: {
		source: "pithings/unkernel@242405bba3ba617b63044c03e6d7d8ce53bf82f1/vk/icd/icd.c",
		sourceSha256: await sha256(icdSourcePath),
		documentation: ".agents/vk.md",
		documentationSha256: await sha256(vkDocPath),
		deviceApiVersion: "1.2.314",
		loaderManifestApiVersion: loaderManifest.ICD.api_version,
		icdArch: "x86_64",
		baselineBooleans: {
			geometryShader: false,
			tessellationShader: false,
			fillModeNonSolid: true,
			bufferDeviceAddress: false,
		},
		baselineFeatureBits: {
			enabled: [
				"fullDrawIndexUint32", "imageCubeArray", "independentBlend", "sampleRateShading", "depthBiasClamp",
				"largePoints", "samplerAnisotropy", "fragmentStoresAndAtomics", "multiDrawIndirect",
				"shaderSampledImageArrayDynamicIndexing", "shaderUniformBufferArrayDynamicIndexing",
				"shaderStorageBufferArrayDynamicIndexing", "robustBufferAccess", "shaderStorageImageWriteWithoutFormat",
				"fillModeNonSolid", "shaderImageGatherExtended",
			],
			conditionalOnHostWebGPUFeatures: [
				"depthClamp", "textureCompressionBC", "textureCompressionETC2", "textureCompressionASTC_LDR",
				"shaderClipDistance", "dualSrcBlend", "drawIndirectFirstInstance", "shaderFloat16", "timestampComputeAndGraphics",
			],
			disabledOutsideDxvkEngineBranch: ["geometryShader", "tessellationShader", "multiViewport", "shaderCullDistance", "occlusionQueryPrecise"],
			bufferDeviceAddress: false,
		},
		dxvkEngineCompatibilityBits: {
			enabledWhenEngineNameIsDXVK: ["geometryShader", "tessellationShader", "multiViewport", "shaderCullDistance", "occlusionQueryPrecise"],
			fillModeNonSolid: true,
			caveat: "the pinned source says DXVK is told these features are present and their use is refused or approximated where it occurs; this is not a general capability claim",
		},
		deviceExtensions: {
			advertised: [
				"VK_KHR_swapchain", "VK_KHR_maintenance1", "VK_KHR_maintenance2", "VK_KHR_maintenance3",
				"VK_KHR_get_memory_requirements2", "VK_KHR_bind_memory2", "VK_KHR_dedicated_allocation",
				"VK_KHR_driver_properties", "VK_KHR_descriptor_update_template", "VK_KHR_create_renderpass2",
				"VK_KHR_depth_stencil_resolve", "VK_KHR_dynamic_rendering", "VK_EXT_extended_dynamic_state",
				"VK_KHR_storage_buffer_storage_class", "VK_KHR_shader_draw_parameters", "VK_KHR_timeline_semaphore",
				"VK_KHR_imageless_framebuffer", "VK_KHR_separate_depth_stencil_layouts",
				"VK_KHR_shader_subgroup_extended_types", "VK_KHR_image_format_list", "VK_KHR_swapchain_mutable_format",
				"VK_KHR_map_memory2", "VK_EXT_map_memory_placed", "VK_EXT_host_query_reset", "VK_KHR_16bit_storage",
				"VK_KHR_8bit_storage", "VK_EXT_custom_border_color",
			],
			conditional: ["VK_KHR_shader_float16_int8 when host shader-f16 is reported", "VK_EXT_shader_viewport_index_layer when vertexLayer is reported"],
			notAdvertised: ["VK_KHR_synchronization2"],
			VK_KHR_synchronization2: "not advertised by the pinned device extension table",
		},
		knownLimitations: [
			"VK_KHR_synchronization2 is not listed in the pinned ICD device extension table.",
			"bufferDeviceAddress is false; vkGetBufferDeviceAddress logs the unsupported condition and returns 0.",
			"geometry and tessellation are false in the baseline feature structure; only the DXVK engine-name branch advertises them, with refused or approximated use as documented by the pinned source.",
			"the pinned Vulkan notes also list logicOp, wideLines, shaderInt16/Int64/Float64, pipeline-statistics queries, sparse resources, and some subgroup operations as unsupported.",
		],
	},
	hostRuntime: {
		unkernelPin: pin,
		sourceArchivePath: "components/host-runtime-source.tar.gz",
		sourceArchiveSha256: hostRuntimeSourceSha,
		browserEntry: "test/wine/browser-check.mjs",
	},
	z2Contract: {
		repository: "wasys-dev/wasys",
		commit: "5a7c21213a81c88c4e3b17be309466998909e0a5",
		path: "integration/abi10-dxvk-browser",
	},
};
const validation = z2.validateAbi10ManifestObject(manifest);
if (!validation.ok) throw new Error(`Z2 ABI10 manifest contract rejected bundle: ${validation.errors.join(", ")}`);
const output = join(bundle, "abi10-bundle-manifest.json");
writeFileSync(output, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`ABI10_MANIFEST_OK abi=10 arch=x86_64 dxvk=1.10.3 files=${files.length} cpu_run=52771126678 cpu_artifact=18250663215`);
