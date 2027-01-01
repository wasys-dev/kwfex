// SPDX-License-Identifier: MIT
// Usage: node verify-ft-live.mjs DIR
// DIR: m2-freetype-live.json and m2-freetype-live.out (with appended host stderr).
// #118 run 53123898144, job 164505125038, artifact 18396075325.
// Verify artifact SHA-256 f44e7a4f949918d78555ca98cc2226e32d57236985daaf84fcb4d4db0f073d6e separately.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

function verify(dir) {
	const read = (name) => readFileSync(join(dir, name), "utf8");
	const report = JSON.parse(read("m2-freetype-live.json"));
	const log = read("m2-freetype-live.out");
	const lines = log.split(/\r?\n/);
	const matching = (p, host = false) => lines.filter((s) => host ? s.startsWith(p) : s.includes(p));
	const one = (p) => { const found = matching(p); assert.equal(found.length, 1, p); return found[0]; };
	const parse = (s, p) => JSON.parse(s.slice(s.indexOf(p) + p.length));
	const marker = (p) => parse(one(p), p);
	assert.match(log, /kernel exited: halt \(code 0\)/);
	assert.doesNotMatch(log, /Kernel panic|wasm trap|KWFEX_M2_FREETYPE_FAIL/);
	assert.equal(report.schema, "kwfex-c2-m2-freetype-live-linux/v2");
	assert.ok(report.cleanHalt && report.liveLinuxIntegration && report.profile === "up64");
	const moduleSha = "eed1d1e272ad8ea63938f7e172bee2a8dd21a7f907781c9a94702279b6b6bb64";
	assert.equal(report.source.z3ArtifactId, "18395532305");
	assert.equal(report.source.moduleSha256, moduleSha);

	const prefix = "KWFEX_M2_FREETYPE_HOST_ACTION profile=up64 ";
	const actions = matching(prefix, true).map((s) => parse(s, prefix));
	assert.ok(actions.length > 0 && actions.every((a) => a.accepted && a.moduleSha256 === moduleSha));
	const reads = actions.filter((a) => a.status === 1).length;
	const writes = actions.filter((a) => a.status === 2 && !(a.op === 4 && a.flags !== 0)).length;
	assert.equal(report.inputReadRestarts, reads);
	assert.equal(report.outputWriteRestarts, writes);

	const faces = [];
	let attempts = [];
	for (const a of actions.filter((x) => x.op === 2)) {
		const f = a.fontRead;
		assert.ok(f && Number.isSafeInteger(f.size) && f.size > 0 && f.size <= 1048576);
		attempts.push(a);
		if (a.status !== 0) {
			assert.ok(a.requiredPageFault && [1, 2].includes(a.status));
			assert.equal(f.bytes, 0); assert.equal(f.stageCopies, 0); continue;
		}
		assert.ok(attempts.every((b) => b.fontRead.base === f.base && b.fontRead.size === f.size &&
			b.arenaVa === a.arenaVa && b.arenaCap === a.arenaCap));
		const bytes = attempts.reduce((sum, b) => sum + b.fontRead.bytes, 0);
		assert.equal(bytes, f.size, "retries copied font data more than once");
		assert.ok(f.calls === 1 && f.stageCopies === 1 && f.stageReuseBytes === f.size && f.stageReuseCalls > 0);
		assert.equal(f.distinctPages, f.pages);
		assert.ok(attempts.length - 1 <= f.pages + 16);
		const font = attempts.filter((b) => b.status === 1 && b.faultSpan?.va === f.base).length;
		const meta = attempts.filter((b) => b.status === 1).length - font;
		const out = attempts.filter((b) => b.status === 2).length;
		assert.equal(font + meta + out, attempts.length - 1);
		faces.push({ arenaVa: a.arenaVa, attempts: attempts.length, retries: attempts.length - 1,
			fontBytes: bytes, fontSize: f.size, inputByteAmplification: bytes / f.size,
			distinctFontPages: f.distinctPages, fontReadFaults: font, metadataReadFaults: meta, outputWriteFaults: out });
		attempts = [];
	}
	assert.ok(attempts.length === 0 && faces.length === 4 && faces.some((f) => f.retries > 0));
	assert.deepEqual(report.newFaceInput, faces);

	const gp = "KWFEX_M2_FREETYPE_MULTI_GLYPH ";
	const glyphs = matching(gp).map((s) => parse(s, gp));
	const multi = marker("KWFEX_M2_FREETYPE_MULTI_PASS ");
	assert.equal(glyphs.length, 64);
	assert.ok(glyphs.every((g, i) => g.code === 33 + i &&
		g.guest_slot_repair === false && g.transparent_object_sharing === true));
	assert.deepEqual(report.multiGlyph.glyphs, glyphs);
	assert.equal(report.multiGlyph.glyphCount, 64);
	assert.ok(multi.first_code === 33 && multi.last_code === 96 && multi.glyph_count === 64);
	assert.ok(multi.guest_slot_repair === false && multi.transparent_object_sharing === true);
	assert.equal(multi.combined_sha256, "7affbf5550e76419b7c1099c3dc4446b6e6d55fb5d837d868b7b41ab32036479");
	assert.equal(report.multiGlyph.combinedSha256, multi.combined_sha256);

	const cow = marker("KWFEX_M2_FREETYPE_COW_CHILD ");
	const dual = marker("KWFEX_M2_FREETYPE_DUAL_PASS ");
	const dp = "KWFEX_M2_FREETYPE_DUAL_GLYPH ";
	const snapshots = matching(dp).map(s => parse(s, dp));
	assert.deepEqual(report.simultaneousFaces, { ...dual, glyphs: snapshots });
	assert.deepEqual(snapshots.map(g => g.code), [65, 66, 67]);
	assert.ok(dual.primary_closed && dual.secondary_after_primary_close && dual.secondary_closed &&
		dual.secondary_view_stable && dual.source_zeroed && dual.primary_unchanged && !dual.guest_slot_repair);
	assert.equal(multi.cached_face_slot_reads, 64);
	assert.ok(glyphs.every(g => g.cached_face_slot_read === true));
	const [first, second, after] = snapshots;
	for (const key of ["face_va", "slot_va", "family_va", "style_va"]) {
		assert.ok(BigInt(first[key]) > 0n && BigInt(second[key]) > 0n);
		assert.notEqual(first[key], second[key]);
		assert.equal(after[key], second[key]);
		assert.equal(cow[key], first[key]);
		assert.ok(glyphs.every(g => g[key] === first[key]), "cached pointer changed: " + key);
	}
	assert.deepEqual(report.forkCow.child, cow);
	assert.ok(report.forkCow.parentUnchanged && cow.code === 66 && cow.transparent_restart &&
		cow.cow_fault_during_guest_write && cow.cow_minor_fault_delta > 0 &&
		cow.guest_slot_repair === false && cow.transparent_object_sharing === true);
	assert.match(one("KWFEX_M2_FREETYPE_COW_PASS "),
		/child_code=66 parent_face_slot_bitmap_unchanged=1 linux_cow_store_resumed=1 cow_fault_during_guest_write=1/);
	assert.match(one("KWFEX_M2_FREETYPE_PROTECT_PASS "),
		/ro_rejected=1 ro_child_sigsegv=1 ro_mutated=0 code_flag_rejected=1 code_mutated=0 code_result_before=17 code_result_after=17/);
	const ro = actions.filter((a) => a.op === 4 && a.flags === 1);
	const code = actions.filter((a) => a.op === 4 && a.flags === 2);
	assert.ok(ro.length === 1 && code.length === 1 && ro[0].status === 2 && code[0].status === -6);
	for (const a of [...ro, ...code]) assert.ok(a.pageSliceWriteDelta === "0" && a.rawWriteByteDelta === 0);
	assert.ok(code[0].codePageGuardRejectDelta === 1 && code[0].codeMarkerBefore?.marked && code[0].codeMarkerAfter?.marked);
	assert.deepEqual(report.protections, { readOnlyRejected: true, readOnlyChildSignal: "SIGSEGV",
		codePageRejected: true, bytesMutated: 0, codeMarkerRetained: true });
	const cold = marker("KWFEX_M2_FREETYPE_COLD_OUTPUT ");
	assert.deepEqual(report.forkColdOutput, cold);
	assert.ok(cold.fork_child && cold.untouched_before_op2 && cold.face_closed && cold.face_va === cold.arena_va);
	return { status: "verified", cleanHalt: true, newFaceInput: faces, inputReadRestarts: reads,
		outputWriteRestarts: writes, glyphCount: 64, combinedSha256: multi.combined_sha256,
		cachedViewReads: multi.cached_face_slot_reads, secondaryViewStable: true,
		cowMinorFaultDelta: cow.cow_minor_fault_delta, readOnlyRejected: true, codeFlagRejected: true };
}

try {
	assert.equal(process.argv.length, 3, "usage: node verify-ft-live.mjs DIR");
	console.log(JSON.stringify(verify(process.argv[2])));
} catch (error) {
	console.log(JSON.stringify({ status: "failed", error: error.message }));
	process.exitCode = 1;
}
