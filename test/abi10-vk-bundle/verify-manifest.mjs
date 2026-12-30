// SPDX-License-Identifier: MIT
// Verify the reusable artifact inventory and delegate ABI/schema checks to Z2.
import { createHash } from "node:crypto";
import { createReadStream, readFileSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";

const [manifestArg, bundleArg, z2Arg] = process.argv.slice(2);
if (!manifestArg || !bundleArg || !z2Arg) {
	throw new Error("usage: verify-manifest.mjs MANIFEST BUNDLE_DIR Z2_CONTRACT_DIR");
}
const manifestPath = resolve(manifestArg);
const bundle = resolve(bundleArg);
const z2Dir = resolve(z2Arg);
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const z2 = await import(pathToFileURL(resolve(z2Dir, "abi10-dxvk-manifest.mjs")).href);
const verified = z2.validateAbi10ManifestObject(manifest);
if (!verified.ok) throw new Error(`Z2 ABI10 manifest contract rejected bundle: ${verified.errors.join(", ")}`);
if (manifest.abi !== 10 || manifest.unkernelPin !== "242405bba3ba617b63044c03e6d7d8ce53bf82f1" || manifest.guestArch !== "x86_64") {
	throw new Error("bundle identity is not the pinned ABI 10 x86-64 profile");
}
const seen = new Set();
for (const entry of manifest.components ?? []) {
	const path = resolve(bundle, entry.path);
	const rel = relative(bundle, path);
	if (!rel || isAbsolute(rel) || rel === ".." || rel.startsWith(`..${sep}`)) throw new Error(`component escapes bundle root: ${entry.path}`);
	if (seen.has(entry.path)) throw new Error(`duplicate component inventory path: ${entry.path}`);
	seen.add(entry.path);
	const hash = createHash("sha256");
	for await (const chunk of createReadStream(path)) hash.update(chunk);
	const actual = hash.digest("hex");
	if (actual !== entry.sha256 || statSync(path).size !== entry.sizeBytes) {
		throw new Error(`component inventory mismatch: ${entry.path}`);
	}
}
if (!Array.isArray(manifest.components) || manifest.components.length < 10) {
	throw new Error("component inventory is missing or incomplete");
}
for (const key of ["kernel", "naga", "debianErofs", "wineData", "wineOpt", "icd"]) {
	const asset = manifest.assets?.[key];
	if (!asset || !seen.has(asset.path)) throw new Error(`required Z2 asset is absent from inventory: ${key}`);
	const component = manifest.components.find((entry) => entry.path === asset.path);
	if (!component || component.sha256 !== asset.sha256 || component.sizeBytes !== asset.sizeBytes) {
		throw new Error(`required Z2 asset differs from inventory: ${key}`);
	}
}
console.log(`ABI10_MANIFEST_VERIFY_OK abi=${manifest.abi} arch=${manifest.guestArch} components=${manifest.components.length}`);
