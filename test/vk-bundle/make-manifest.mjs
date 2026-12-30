import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";

const [componentArg, configArg, outputArg, upstreamArg] = process.argv.slice(2);
if (!componentArg || !configArg || !outputArg || !upstreamArg) {
	throw new Error("usage: make-manifest.mjs COMPONENTS_DIR KERNEL_CONFIG OUTPUT_JSON UPSTREAM_ROOT");
}

const componentsDir = resolve(componentArg);
const configPath = resolve(configArg);
const outputPath = resolve(outputArg);
const upstreamRoot = resolve(upstreamArg);
const unkernelPin = "3aa13b15fb25da369d3ce861cd1b6f6ae491624d";
const z2Pin = "185dc5e4d42ee5cc1f740b62511b3f771978b675";

const expected = [
	["unkernel.wasm", "wasm32", "kernel-bundle"],
	["kwvk-naga.wasm", "wasm32", "spirv-to-wgsl-translator"],
	["libvulkan.so.1", "x86-64", "guest-vulkan-loader"],
	["libvulkan_kw.so", "x86-64", "guest-vulkan-icd"],
	["libwayland-client.so.0", "x86-64", "guest-wayland-client-library"],
	["kw_icd.json", "json", "vulkan-icd-manifest"],
	["wlandr", "aarch64", "host-side-wayland-relay"],
	["runas", "x86-64", "guest-privilege-drop-launcher"],
	["x86-root.ext4", "ext4", "debian-trixie-wayland-root-disk"],
	["vk_wayland_probe", "x86-64", "z2-wayland-vulkan-probe"],
	["probe.vert.spv", "spirv", "z2-vertex-shader"],
	["probe.frag.spv", "spirv", "z2-fragment-shader"],
];

function sha256(bytes) {
	return createHash("sha256").update(bytes).digest("hex");
}

function elfInfo(path, expectedMachine) {
	const header = execFileSync("readelf", ["-h", path], { encoding: "utf8" });
	const dynamic = execFileSync("readelf", ["-d", path], { encoding: "utf8" });
	const elfClass = header.match(/^\s*Class:\s*(.+)$/m)?.[1]?.trim();
	const machine = header.match(/^\s*Machine:\s*(.+)$/m)?.[1]?.trim();
	if (elfClass !== "ELF64") throw new Error(`${basename(path)} is not ELF64: ${elfClass}`);
	if (expectedMachine === "x86-64" && !/x86-64/i.test(machine || "")) {
		throw new Error(`${basename(path)} is not x86-64: ${machine}`);
	}
	if (expectedMachine === "aarch64" && !/aarch64/i.test(machine || "")) {
		throw new Error(`${basename(path)} is not aarch64: ${machine}`);
	}
	const needed = [...dynamic.matchAll(/Shared library: \[([^\]]+)\]/g)].map((m) => m[1]).sort();
	return { elfClass, machine, dtNeeded: needed };
}

const kernelConfig = readFileSync(configPath, "utf8");
for (const setting of ["CONFIG_WASM_X86=y", "CONFIG_VSOCKETS=y", "CONFIG_KWVSOCK=y"]) {
	if (!kernelConfig.split(/\r?\n/).includes(setting)) throw new Error(`required kernel config missing: ${setting}`);
}

const components = expected.map(([name, expectedMachine, role]) => {
	const path = join(componentsDir, name);
	const bytes = readFileSync(path);
	const stat = statSync(path);
	if (name.endsWith(".wasm") && (bytes.length < 8 || bytes[0] !== 0 || bytes.toString("ascii", 1, 4) !== "asm")) {
		throw new Error(`${name} does not have the WebAssembly magic`);
	}
	const isElf = bytes.length >= 4 && bytes[0] === 0x7f && bytes.toString("ascii", 1, 4) === "ELF";
	if (["libvulkan.so.1", "libvulkan_kw.so", "libwayland-client.so.0", "wlandr", "runas", "vk_wayland_probe"].includes(name) && !isElf) {
		throw new Error(`${name} is not an ELF executable or shared object`);
	}
	const elf = isElf ? elfInfo(path, expectedMachine) : undefined;
	if (name === "vk_wayland_probe") {
		for (const library of ["libvulkan.so.1", "libwayland-client.so.0", "libc.so.6"]) {
			if (!elf.dtNeeded.includes(library)) throw new Error(`probe DT_NEEDED is missing ${library}`);
		}
	}
	return {
		name,
		path: `components/${name}`,
		role,
		sizeBytes: stat.size,
		sha256: sha256(bytes),
		...(elf ? elf : { format: name.endsWith(".wasm") ? "WebAssembly" : expectedMachine }),
	};
});

const manifestBytes = readFileSync(join(componentsDir, "kw_icd.json"), "utf8");
const icdJson = JSON.parse(manifestBytes);
const icdSource = readFileSync(join(upstreamRoot, "vk/icd/icd.c"), "utf8");
const apiMatch = icdSource.match(/p->apiVersion\s*=\s*VK_MAKE_VERSION\((\d+)\s*,\s*(\d+)\s*,\s*(\d+)\)/);
if (!apiMatch) throw new Error("could not read VkPhysicalDeviceProperties API version from pinned icd.c");
const icdSourceApiVersion = `${apiMatch[1]}.${apiMatch[2]}.${apiMatch[3]}`;
if (icdSourceApiVersion !== "1.2.314") throw new Error(`unexpected ICD source API version: ${icdSourceApiVersion}`);
if (/VK_KHR_SYNCHRONIZATION_2_EXTENSION_NAME|"VK_KHR_synchronization2"/.test(icdSource)) {
	throw new Error("source audit changed: VK_KHR_synchronization2 is present; update the unsupported-feature report");
}

const manifest = {
	schemaVersion: 1,
	createdBy: "C3 vk-bundle CI",
	wasysCommit: process.env.GITHUB_SHA || null,
	upstream: {
		repository: "pithings/unkernel",
		commit: unkernelPin,
		configuration: {
			CONFIG_WASM_X86: true,
			CONFIG_VSOCKETS: true,
			CONFIG_KWVSOCK: true,
			guestArch: "x86_64",
			kernelMemoryVariant: "32-bit-memory lowering for broad browser support",
		},
	},
	fixture: {
		repository: "wasys-dev/wasys",
		commit: z2Pin,
		path: "integration/upstream-vk-browser",
		ownership: "consumed from the pinned Z2 source tree; not copied or modified",
	},
	components,
	vulkanSupportAudit: {
		icdSourceCommit: unkernelPin,
		loaderManifestApiVersion: icdJson.ICD?.api_version,
		icdSourceApiVersion,
		apiVersionMismatch: icdJson.ICD?.api_version !== icdSourceApiVersion,
		missingDeviceExtensions: ["VK_KHR_synchronization2"],
		unsupportedFeatures: {
			geometryShader: false,
			fillModeNonSolid: false,
			bufferDeviceAddress: false,
		},
		unsupportedFeatureEvidence: {
			geometryShader: "not enabled by the pinned ICD feature map; false default retained",
			fillModeNonSolid: "not enabled by the pinned ICD feature map; false default retained",
			bufferDeviceAddress: "the pinned ICD returns 0 and documents bufferDeviceAddress as false",
		},
		spoofedFeatures: false,
	},
	rendererPolicy: {
		softwareRendererLabel: "swiftshader_functional_only",
		perfClaimAllowed: false,
	},
	comparisonMode: "pinned_upstream_bundle_functional_proof_only",
};

if (manifest.vulkanSupportAudit.loaderManifestApiVersion !== "1.0.314") {
	throw new Error(`unexpected ICD manifest api_version: ${manifest.vulkanSupportAudit.loaderManifestApiVersion}`);
}
if (manifest.vulkanSupportAudit.icdSourceApiVersion !== "1.2.314") {
	throw new Error(`unexpected ICD source API version: ${manifest.vulkanSupportAudit.icdSourceApiVersion}`);
}

writeFileSync(outputPath, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`VK_BUNDLE_MANIFEST=${outputPath}`);
console.log(`VK_BUNDLE_COMPONENTS=${components.length}`);
