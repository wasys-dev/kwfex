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

cpSync(join(srcTree, "js"), join(dstTree, "js"), { recursive: true });
cpSync(srcRemapHelper, join(dstTree, "js/core/z2-remap-vertex-locations.mjs"));

let code = readFileSync(dstVkHost, "utf8");

// 1. Import Z2 remap/telemetry helpers at top of vk-host.ts.
const helperImport =
  `import { buildDenseLocationMap, extractUsedVertexInputLocations, extractVertexInputLocations, extractVertexOutputLocations, remapVertexInputWgsl } from "./z2-remap-vertex-locations.mjs";\n`;
if (!code.includes("import ")) throw new Error("failed to find import anchor in vk-host.ts");
code = code.replace("import ", helperImport + "import ");

// 2. Capture adapter.limits right inside vkDeviceDescriptor().
const devDescAnchor =
  `return { label: "kwvk", requiredFeatures: VK_FEATURES.filter((f) => adapter.features.has(f)), requiredLimits };`;
if (!code.includes(devDescAnchor)) throw new Error("failed to find vkDeviceDescriptor anchor in vk-host.ts");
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

// 3. Apply vertexLocationMap + pruneDeadWgslLocs WGSL post-pass inside translate().
const translateAnchor =
  `const { relink, keepReadOnly, samplers, ...topts } = opts as VkShaderOpts & { relink?: Record<number, string>; keepReadOnly?: boolean; samplers?: [string, SamplerPatch][] };`;
const relinkAnchor = `if (relink) res = { ...res, wgsl: relinkVertexOutputs(res.wgsl, relink) };`;
if (!code.includes(translateAnchor) || !code.includes(relinkAnchor)) {
  throw new Error("failed to find translate() relink anchors in vk-host.ts");
}
code = code.replace(
  translateAnchor,
  `const { relink, keepReadOnly, samplers, vertexLocationMap, pruneDeadWgslLocs, ...topts } = opts as VkShaderOpts & { relink?: Record<number, string>; keepReadOnly?: boolean; samplers?: [string, SamplerPatch][]; vertexLocationMap?: Record<number, number>; pruneDeadWgslLocs?: number[] };`,
);
code = code.replace(
  relinkAnchor,
  `${relinkAnchor}
\t\t\t\tif ((vertexLocationMap || pruneDeadWgslLocs?.length) && topts.stage === "vertex") res = { ...res, wgsl: remapVertexInputWgsl(res.wgsl, vertexLocationMap || {}, pruneDeadWgslLocs || []) };`,
);

// 4. Emit compact (< 220 char) telemetry lines in graphicsPipeline() and, in "remap" mode,
//    coherently remap ALL live VS inputs and prune ONLY provably unreferenced dead attrs!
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

if (!code.includes(gpAnchor)) throw new Error("failed to find graphicsPipeline vertex layout anchor in vk-host.ts");

const remapEnabled = mode === "remap" ? "true" : "false";
const gpReplacement = `if (!(c as any)._z2LimitsLogged) {
\t\t(c as any)._z2LimitsLogged = true;
\t\tc.log("Z2_VATTR_LIMITS " + JSON.stringify({
\t\t\tadapter: (globalThis as any).__z2VattrAdapterLimits ?? null,
\t\t\tdevMaxVattr: c.dev.limits?.maxVertexAttributes ?? null,
\t\t\tdevMaxVbuf: c.dev.limits?.maxVertexBuffers ?? null,
\t\t\tdevMaxStride: c.dev.limits?.maxVertexBufferArrayStride ?? null,
\t\t\tdevMaxInter: c.dev.limits?.maxInterStageShaderVariables ?? null,
\t\t\ticdMaxVattr: "vk/icd/icd.c:379",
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
\tconst vsWgsl = vsStage?.res?.wgsl || "";
\tconst wgslDeclared = vsStage ? extractVertexInputLocations(vsWgsl) : [];
\tconst wgslUsed = vsStage ? extractUsedVertexInputLocations(vsWgsl) : [];
\tconst wgslOutputs = vsStage ? extractVertexOutputLocations(vsWgsl) : [];
\tconst pLocs = vAttrs.map((a: any) => a.location);
\tconst plan = buildDenseLocationMap(pLocs, wgslDeclared, maxVattr, wgslUsed);
\tif (plan.needed || vAttrs.some((a: any) => a.location >= 12) || wgslDeclared.some((l: number) => l >= 12)) {
\t\tc.log("Z2_VATTR_TELEM " + JSON.stringify({
\t\t\tpid: msg.id, mode: "${mode}", maxVattr,
\t\t\tpipeCount: vAttrs.length, pipeMax: Math.max(-1, ...pLocs),
\t\t\tdecl: wgslDeclared, used: wgslUsed, out: wgslOutputs,
\t\t\tliveCount: plan.liveCount, deadPipe: plan.deadPipeLocs.length, deadWgsl: plan.deadWgslLocs.length,
\t\t\tneeded: plan.needed, abort: plan.abort,
\t\t}));
\t\tc.log("Z2_VATTR_BIND " + JSON.stringify({
\t\t\tpid: msg.id,
\t\t\tb: bindings.map((b: any) => ({ b: b.binding, s: b.stride, r: b.inputRate === 1 ? "inst" : "vtx" })),
\t\t\tn: plan.live.length,
\t\t}));
\t\tconst liveAttrList = vAttrs.filter((a: any) => plan.live.includes(a.location)).map((a: any) => ({ l: a.location, b: a.binding, o: a.offset, f: a.format }));
\t\tfor (let ai = 0; ai < liveAttrList.length; ai += 4) {
\t\t\tc.log("Z2_VATTR_ATTRS " + JSON.stringify({ pid: msg.id, i: ai, a: liveAttrList.slice(ai, ai + 4) }));
\t\t}
\t\tif (msg.id === 94 || plan.maxLocation >= maxVattr) {
\t\t\tconst lines = vsWgsl.split("\\n").slice(0, 45);
\t\t\tfor (let li = 0; li < lines.length; ++li) c.log(\`Z2_VS_SRC p=\${msg.id} l=\${li + 1} \${lines[li].slice(0, 180)}\`);
\t\t}
\t}
\tlet activeLocMap: Record<number, number> | null = null;
\tlet liveSet: Set<number> | null = null;
\tif (${remapEnabled} && plan.needed) {
\t\tif (plan.abort || !plan.map) {
\t\t\tc.log("Z2_VATTR_REMAP_ABORT " + JSON.stringify({ pid: msg.id, reason: plan.reason, liveCount: plan.liveCount, maxVattr }));
\t\t\tthrow new VkResultError(\`Z2_VATTR_REMAP_ABORT pipeline \${msg.id}: \${plan.reason}\`, VK_ERROR_FEATURE_NOT_PRESENT);
\t\t}
\t\tactiveLocMap = plan.map;
\t\tliveSet = new Set(plan.live);
\t\tif (vsStage) {
\t\t\tconst rOpts = { ...vsStage.opts, vertexLocationMap: activeLocMap, pruneDeadWgslLocs: plan.deadWgslLocs };
\t\t\tconst remapped = c.translate(vsStage.mod, rOpts);
\t\t\tconst newIn = extractVertexInputLocations(remapped.res?.wgsl || "");
\t\t\tconst newOut = extractVertexOutputLocations(remapped.res?.wgsl || "");
\t\t\tstages = stages.slice();
\t\t\tstages[vsIdx] = { ...vsStage, opts: rOpts, ...remapped };
\t\t\tconst outEq = JSON.stringify(wgslOutputs) === JSON.stringify(newOut);
\t\t\tc.log("Z2_VATTR_REMAP_APPLIED " + JSON.stringify({
\t\t\t\tpid: msg.id,
\t\t\t\tmap: activeLocMap,
\t\t\t\tpp: plan.deadPipeLocs.length,
\t\t\t\tpw: plan.deadWgslLocs.length,
\t\t\t\toutEq,
\t\t\t}));
\t\t\tc.log("Z2_VATTR_REMAP_LOCS " + JSON.stringify({
\t\t\t\tpid: msg.id,
\t\t\t\tbeforeUsed: wgslUsed,
\t\t\t\tafterIn: newIn,
\t\t\t\tout: newOut,
\t\t\t}));
\t\t}
\t}
\tconst buffers = bindings
\t\t.map((b: any) => {
\t\t\tconst attrsForBinding = vAttrs.filter((a: any) => a.binding === b.binding && (!liveSet || liveSet.has(a.location)));
\t\t\tif (liveSet && attrsForBinding.length === 0) return null;
\t\t\treturn {
\t\t\t\tbinding: b.binding,
\t\t\t\tlast: Math.max(0, ...attrsForBinding.map((a: any) => a.offset + (vkFormat(a.format)?.bpb || 0))),
\t\t\t\tdesc: {
\t\t\t\t\tarrayStride: b.stride,
\t\t\t\t\tstepMode: b.inputRate === 1 ? "instance" : "vertex",
\t\t\t\t\tattributes: attrsForBinding.map((a: any) => {
\t\t\t\t\t\tconst f = vkFormat(a.format)?.vtx;
\t\t\t\t\t\tif (!f) throw new Error(\`unsupported vertex format \${a.format}\`);
\t\t\t\t\t\tconst loc = activeLocMap && Object.hasOwn(activeLocMap, a.location) ? activeLocMap[a.location] : a.location;
\t\t\t\t\t\treturn { format: f, offset: a.offset, shaderLocation: loc };
\t\t\t\t\t}),
\t\t\t\t},
\t\t\t};
\t\t})
\t\t.filter(Boolean);`;

code = code.replace(gpAnchor, gpReplacement);
writeFileSync(dstVkHost, code, "utf8");

const afterSha = sha256(srcVkHost);
if (beforeSha !== afterSha) throw new Error("source unkernel vk-host.ts mutated unexpectedly");
console.log(`Z2_VK_HOST_OVERLAY_OK mode=${mode} src_sha256=${beforeSha} overlay_sha256=${sha256(dstVkHost)} unkernel_untouched=true`);
