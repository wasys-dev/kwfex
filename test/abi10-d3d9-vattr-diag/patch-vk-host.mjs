// SPDX-License-Identifier: MIT
// Isolated CI host-overlay patcher for vendor/unkernel/js/core/vk-host.ts.
// NEVER modifies pithings/unkernel checkout; writes ONLY to an isolated temp copy!
import { createHash } from "node:crypto";
import { cpSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const [srcTreeArg, dstTreeArg, mode] = process.argv.slice(2);
if (!srcTreeArg || !dstTreeArg || !["telemetry", "remap"].includes(mode)) {
  throw new Error("usage: patch-vk-host.mjs SRC_UNKERNEL_DIR DST_OVERLAY_DIR telemetry|remap");
}
const srcTree = resolve(srcTreeArg);
const dstTree = resolve(dstTreeArg);
const srcVkHost = join(srcTree, "js/core/vk-host.ts");
const dstVkHost = join(dstTree, "js/core/vk-host.ts");
const srcRemapHelper = resolve(new URL("./remap-vertex-locations.mjs", import.meta.url).pathname);

if (!existsSync(srcVkHost)) throw new Error(`missing source vk-host.ts: ${srcVkHost}`);
const sha256 = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const beforeSha = sha256(srcVkHost);

// Copy only js/ (plus symlink/keep rest via --tree overlay semantics; browser-check.mjs
// reads js/ from --tree while reading vendor/build from own or --tree!).
cpSync(join(srcTree, "js"), join(dstTree, "js"), { recursive: true });
cpSync(srcRemapHelper, join(dstTree, "js/core/z2-remap-vertex-locations.mjs"));

let code = readFileSync(dstVkHost, "utf8");

// 1. Import Z2 remap/telemetry helpers at top of vk-host.ts.
const importAnchor = `import { createShaderTranslator`;
const importFallback = `import `;
const helperImport = `import { buildDenseLocationMap, extractVertexInputLocations, extractVertexOutputLocations, remapVertexInputWgsl } from "./z2-remap-vertex-locations.mjs";\n`;
if (code.includes(importAnchor)) {
  code = code.replace(importAnchor, helperImport + importAnchor);
} else if (code.includes(importFallback)) {
  code = code.replace(importFallback, helperImport + importFallback);
} else {
  throw new Error("failed to find import anchor in vk-host.ts");
}

// 2. Log adapter vs requested/device WebGPU limits right after device creation.
const devDescAnchor = `return { label: "kwvk", requiredFeatures: VK_FEATURES.filter((f) => adapter.features.has(f)), requiredLimits };`;
if (!code.includes(devDescAnchor)) {
  throw new Error("failed to find vkDeviceDescriptor anchor in vk-host.ts");
}
code = code.replace(
  devDescAnchor,
  `(globalThis as any).__z2VattrAdapterLimits = {
\t\tmaxVertexAttributes: adapter.limits?.maxVertexAttributes,
\t\tmaxVertexBuffers: adapter.limits?.maxVertexBuffers,
\t\tmaxVertexBufferArrayStride: adapter.limits?.maxVertexBufferArrayStride,
\t\tmaxInterStageShaderVariables: adapter.limits?.maxInterStageShaderVariables,
\t\trequestedMaxVertexAttributes: requiredLimits.maxVertexAttributes,
\t};
\t${devDescAnchor}`,
);

// 3. Apply vertexLocationMap WGSL post-pass inside translate() right beside relinkVertexOutputs.
const translateAnchor = `const { relink, keepReadOnly, samplers, ...topts } = opts as VkShaderOpts & { relink?: Record<number, string>; keepReadOnly?: boolean; samplers?: [string, SamplerPatch][] };`;
const relinkAnchor = `if (relink) res = { ...res, wgsl: relinkVertexOutputs(res.wgsl, relink) };`;
if (!code.includes(translateAnchor) || !code.includes(relinkAnchor)) {
  throw new Error("failed to find translate() relink anchors in vk-host.ts");
}
code = code.replace(
  translateAnchor,
  `const { relink, keepReadOnly, samplers, vertexLocationMap, ...topts } = opts as VkShaderOpts & { relink?: Record<number, string>; keepReadOnly?: boolean; samplers?: [string, SamplerPatch][]; vertexLocationMap?: Record<number, number> };`,
);
code = code.replace(
  relinkAnchor,
  `${relinkAnchor}
\t\t\t\tif (vertexLocationMap && topts.stage === "vertex") res = { ...res, wgsl: remapVertexInputWgsl(res.wgsl, vertexLocationMap) };`,
);

// 4. Emit Z2_VATTR_TELEM in graphicsPipeline() and, in "remap" mode, apply coherent dense remap
//    STRICTLY gated on liveCount <= device.limits.maxVertexAttributes (ZERO clamping/dropping!).
const gpAnchor = `const stages = c.stages(msg, pl.setLayouts.length, pl.setLayouts);
\tconst layout = c.pipelineLayout(msg.layout, stages);
\tconst vi = msg.vertexInputState || {};
\tconst bindings = (vi.vertexBindingDescriptions || []).slice().sort((a: any, b: any) => a.binding - b.binding);
\tconst buffers = bindings.map((b: any) => ({
\t\tbinding: b.binding,
\t\t// where an element's last attribute ends (vk-exec.ts elements)
\t\tlast: Math.max(0, ...(vi.vertexAttributeDescriptions || []).filter((a: any) => a.binding === b.binding).map((a: any) => a.offset + (vkFormat(a.format)?.bpb || 0))),
\t\tdesc: {
\t\t\tarrayStride: b.stride,
\t\t\tstepMode: b.inputRate === 1 ? "instance" : "vertex",
\t\t\tattributes: (vi.vertexAttributeDescriptions || [])
\t\t\t\t.filter((a: any) => a.binding === b.binding)
\t\t\t\t.map((a: any) => {
\t\t\t\t\tconst f = vkFormat(a.format)?.vtx;
\t\t\t\t\tif (!f) throw new Error(\`unsupported vertex format \${a.format}\`);
\t\t\t\t\treturn { format: f, offset: a.offset, shaderLocation: a.location };
\t\t\t\t}),
\t\t},
\t}));`;

if (!code.includes(gpAnchor)) {
  throw new Error("failed to find graphicsPipeline vertex layout anchor in vk-host.ts");
}

const remapEnabled = mode === "remap" ? "true" : "false";
const gpReplacement = `const gpReplacement = `if (!(c as any)._z2LimitsLogged) {
\t\t(c as any)._z2LimitsLogged = true;
\t\tc.log("Z2_VATTR_ADAPTER_LIMITS " + JSON.stringify({
\t\t\tadapter: (globalThis as any).__z2VattrAdapterLimits ?? null,
\t\t\tdeviceMaxVertexAttributes: c.dev.limits?.maxVertexAttributes ?? null,
\t\t\tdeviceMaxVertexBuffers: c.dev.limits?.maxVertexBuffers ?? null,
\t\t\tdeviceMaxVertexBufferArrayStride: c.dev.limits?.maxVertexBufferArrayStride ?? null,
\t\t\tdeviceMaxInterStageShaderVariables: c.dev.limits?.maxInterStageShaderVariables ?? null,
\t\t\ticdMaxVertexInputAttributesNote: "vk/icd/icd.c:379 lim(L, maxVertexAttributes, 16)",
\t\t}));
\t}
\tlet stages = c.stages(msg, pl.setLayouts.length, pl.setLayouts);
\tconst layout = c.pipelineLayout(msg.layout, stages);
\tconst vi = msg.vertexInputState || {};
\tconst bindings = (vi.vertexBindingDescriptions || []).slice().sort((a: any, b: any) => a.binding - b.binding);
\tconst vAttrs = vi.vertexAttributeDescriptions || [];
\tconst maxVattr = c.dev.limits?.maxVertexAttributes ?? 16;
\tconst vsIdx = stages.findIndex((s: any) => s.kind === "vertex");
\tconst vsStage = vsIdx >= 0 ? stages[vsIdx] : undefined;
\tconst wgslInputs = vsStage ? extractVertexInputLocations(vsStage.res?.wgsl || "") : [];
\tconst wgslOutputs = vsStage ? extractVertexOutputLocations(vsStage.res?.wgsl || "") : [];
\tconst pLocs = vAttrs.map((a: any) => a.location);
\tconst plan = buildDenseLocationMap(pLocs, wgslInputs, maxVattr);
\tif (plan.needed || vAttrs.some((a: any) => a.location >= 12) || wgslInputs.some((l: number) => l >= 12)) {
\t\tc.log("Z2_VATTR_TELEM " + JSON.stringify({
\t\t\tmode: "${mode}",
\t\t\tpipelineId: msg.id,
\t\t\tdeviceMaxVertexAttributes: maxVattr,
\t\t\tdeviceMaxVertexBuffers: c.dev.limits?.maxVertexBuffers ?? null,
\t\t\tdeviceMaxVertexBufferArrayStride: c.dev.limits?.maxVertexBufferArrayStride ?? null,
\t\t\tbindings: bindings.map((b: any) => ({ binding: b.binding, stride: b.stride, stepMode: b.inputRate === 1 ? "instance" : "vertex" })),
\t\t\tattrs: vAttrs.map((a: any) => ({ location: a.location, binding: a.binding, offset: a.offset, vkFormat: a.format, wgslFormat: vkFormat(a.format)?.vtx ?? null })),
\t\t\twgslInputs,
\t\t\twgslOutputs,
\t\t\tunion: plan.union,
\t\t\tliveCount: plan.liveCount,
\t\t\tmaxLocation: plan.maxLocation,
\t\t\tneeded: plan.needed,
\t\t\tabort: plan.abort,
\t\t\tmap: plan.map,
\t\t}));
\t}
\tlet activeLocMap: Record<number, number> | null = null;
\tif (${remapEnabled} && plan.needed) {
\t\tif (plan.abort || !plan.map) {
\t\t\tc.log("Z2_VATTR_REMAP_ABORT " + JSON.stringify({ pipelineId: msg.id, reason: plan.reason, liveCount: plan.liveCount, maxVattr }));
\t\t\tthrow new VkResultError(\`Z2_VATTR_REMAP_ABORT pipeline \${msg.id}: \${plan.reason}\`, VK_ERROR_FEATURE_NOT_PRESENT);
\t\t}
\t\tactiveLocMap = plan.map;
\t\tif (vsStage) {
\t\t\tconst rOpts = { ...vsStage.opts, vertexLocationMap: activeLocMap };
\t\t\tconst remapped = c.translate(vsStage.mod, rOpts);
\t\t\tconst newIn = extractVertexInputLocations(remapped.res?.wgsl || "");
\t\t\tconst newOut = extractVertexOutputLocations(remapped.res?.wgsl || "");
\t\t\tstages = stages.slice();
\t\t\tstages[vsIdx] = { ...vsStage, opts: rOpts, ...remapped };
\t\t\tc.log("Z2_VATTR_REMAP_APPLIED " + JSON.stringify({ pipelineId: msg.id, map: activeLocMap, beforeIn: wgslInputs, afterIn: newIn, beforeOut: wgslOutputs, afterOut: newOut }));
\t\t}
\t}
\tconst buffers = bindings.map((b: any) => ({
\t\tbinding: b.binding,
\t\t// where an element's last attribute ends (vk-exec.ts elements)
\t\tlast: Math.max(0, ...vAttrs.filter((a: any) => a.binding === b.binding).map((a: any) => a.offset + (vkFormat(a.format)?.bpb || 0))),
\t\tdesc: {
\t\t\tarrayStride: b.stride,
\t\t\tstepMode: b.inputRate === 1 ? "instance" : "vertex",
\t\t\tattributes: vAttrs
\t\t\t\t.filter((a: any) => a.binding === b.binding)
\t\t\t\t.map((a: any) => {
\t\t\t\t\tconst f = vkFormat(a.format)?.vtx;
\t\t\t\t\tif (!f) throw new Error(\`unsupported vertex format \${a.format}\`);
\t\t\t\t\tconst loc = activeLocMap && Object.hasOwn(activeLocMap, a.location) ? activeLocMap[a.location] : a.location;
\t\t\t\t\treturn { format: f, offset: a.offset, shaderLocation: loc };
\t\t\t\t}),
\t\t},
\t}));`;

code = code.replace(gpAnchor, gpReplacement);
writeFileSync(dstVkHost, code, "utf8");

const afterSha = sha256(srcVkHost);
if (beforeSha !== afterSha) throw new Error("source unkernel vk-host.ts mutated unexpectedly");
console.log(`Z2_VK_HOST_OVERLAY_OK mode=${mode} src_sha256=${beforeSha} overlay_sha256=${sha256(dstVkHost)} unkernel_untouched=true`);
