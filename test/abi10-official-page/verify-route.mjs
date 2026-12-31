// SPDX-License-Identifier: MIT
// Static contract check for the pinned upstream page and its shared Wine relay.
import { readFileSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const options = new Map();
for (let i = 2; i < process.argv.length; i += 2) options.set(process.argv[i], process.argv[i + 1]);
const upstream = resolve(options.get("--upstream") ?? "");
const out = resolve(options.get("--out") ?? "");
if (!options.has("--upstream") || !options.has("--out")) {
	throw new Error("usage: verify-route.mjs --upstream DIR --out FILE");
}

const read = (path) => readFileSync(resolve(upstream, path), "utf8");
const contractPath = resolve(dirname(fileURLToPath(import.meta.url)), "contract.json");
const contract = JSON.parse(readFileSync(contractPath, "utf8"));
const frozenWineInventory = contract.matchedX86DesktopRelay?.frozenBundleWineInventory;
const presentWineTrees = frozenWineInventory?.presentWineTrees ?? [];
const hasGeProton11X8664 = presentWineTrees.some((tree) =>
	tree.name === "GE-Proton11-20" && tree.path === "/opt/wine/proton-x86_64" && tree.sizeMiB === 1581);
const hasWow64 = presentWineTrees.some((tree) =>
	tree.name === "wow64" && tree.path === "/opt/wine/wow64" && tree.sizeMiB === 530);
if (contract.abi !== 10 || contract.unkernelPin !== "242405bba3ba617b63044c03e6d7d8ce53bf82f1" ||
    contract.frozenBundle?.bundleArtifact?.artifactId !== "18270370386" ||
    contract.matchedX86DesktopRelay?.selectedFlavour !== "wow64" ||
    contract.matchedX86DesktopRelay?.frozenBundleHasFlavour !== "proton-x86_64" ||
    frozenWineInventory?.inventoryArtifactId !== "18270370386" ||
    frozenWineInventory?.immutableDiskArtifactId !== "18270370386" || !hasGeProton11X8664 || !hasWow64 ||
    contract.matchedX86DesktopRelay?.protonX8664DataOverlay?.dataArtifact?.artifactId !== "18294957493") {
	throw new Error("published page contract is not pinned to the frozen ABI 10 x86 Wine inventory and separate Z3 overlay");
}
const checks = [
	["official page run instructions", read(".agents/wine.md"), "node test/wine/page-check.mjs --gpu"],
	["upstream Xwayland display relay", read(".agents/wine.md"), "Xwayland, `DISPLAY=:1`"],
	["stock page Wine flavour", read("web/src/apps/wine.ts"), "kw-wine-env proton-arm64"],
	["stock page release recipe", read("guest/wine/recipe.sh"), "for n in proton-arm64 dxvk-1"],
	["wow64 x86-64 ICD selection", read("test/wine/kw-wine-env"), "wow64) export VK_DRIVER_FILES=$k/x86_64/kw_icd.json"],
	["proton-x86_64 ICD selection", read("test/wine/kw-wine-env"), "amd64 | proton-x86_64) export VK_DRIVER_FILES=$k/x86_64/kw_icd.json:$k/i386/kw_icd.json"],
	["normal ALSA dmix path", read("test/wine/kw-wine-env"), "pcm.kwmix { type dmix"],
	["page input checks", read("test/wine/page-check.mjs"), "wine typing"],
	["page mouse check", read("test/wine/page-check.mjs"), "wine menu by mouse"],
	["page Save As check", read("test/wine/page-check.mjs"), "wine Save As"],
	["page warm relaunch support", read("test/wine/page-check.mjs"), "flag(\"--again\")"],
	["upstream Wine selector", read("test/wine/kw-wine"), "exec wine \"$@\""],
];
const failures = checks.filter(([, text, needle]) => !text.includes(needle)).map(([name]) => name);
if (failures.length) throw new Error(`pinned upstream page contract changed: ${failures.join(", ")}`);

const report = {
	status: "verified",
	upstreamPin: "242405bba3ba617b63044c03e6d7d8ce53bf82f1",
	frozenBundleArtifactId: contract.frozenBundle.bundleArtifact.artifactId,
	frozenBundleArtifactSha256: contract.frozenBundle.bundleArtifact.artifactSha256,
	stockPage: {
		entry: "test/wine/page-check.mjs",
		flavour: "proton-arm64",
		unixElfArchitecture: "aarch64",
		translator: "FEX",
		icdArchitecture: "arm64",
		icdLibraryPath: "/usr/lib/kw/libvulkan_kw.so",
		display: "wland + Xwayland, DISPLAY=:1, winex11.drv",
		inputChecks: ["typing", "mouse menu", "Save As"],
		audio: "kw-wine-env default ALSA dmix when guest sound device exists; no null override",
	},
	x86Relay: {
		flavour: "wow64",
		unixElfArchitecture: "x86_64",
		icdEnvironment: "VK_DRIVER_FILES=/usr/lib/kw/x86_64/kw_icd.json",
		icdLibraryPath: "/usr/lib/kw/x86_64/libvulkan_kw.so",
		dxvk: "1.10.3 from the pinned #91 disk",
		attachTo: "the same active official-page KW.vm through KW.vm.exec",
		frozenBundleInventory: {
			artifactId: contract.matchedX86DesktopRelay.frozenBundleWineInventory.immutableDiskArtifactId,
			status: "x86 Wine trees are present in the immutable wine-opt.ext4; do not mistake the official page's ARM64 bind mount for bundle inventory",
			presentWineTrees: contract.matchedX86DesktopRelay.frozenBundleWineInventory.presentWineTrees,
		},
		protonX8664WritableDataOverlay: contract.matchedX86DesktopRelay.protonX8664DataOverlay,
	},
	checks: checks.map(([name]) => name),
	limitations: [
		"This source-contract check does not claim that a live x86 application was launched by the official page in this workflow.",
		"The #91 immutable wine-opt.ext4 contains x86 Wine trees, while the live official page may bind an ARM64 app tree over /opt/wine; the #113 writable Proton-x64 overlay is a separate opt-in input.",
	],
};
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
console.log(`C3_UPSTREAM_ROUTE_CONTRACT_PASS checks=${checks.length} stock=proton-arm64/aarch64+FEX x86=wow64|proton-x86_64/x86_64 frozen91=x86-present z3Overlay=18294957493`);
