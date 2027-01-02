#!/usr/bin/env node
// SPDX-License-Identifier: MIT
//
// Opt-in combined KBT1 + KTX2 + KDF2 Wine 11.0 consumer smoke verifier for the 6 genuine
// third-party open-source Windows PEs (`third_party_upstream_pe`).
//
// Compares the smoke arm's per-PE final framebuffer SHA-256 against the `stock_x86` baseline
// produced in the same CI job and prints honest KTX2/KDF2 consumer marker totals. Absent
// telemetry is reported as "n/a" (never coerced to 0). Exits non-zero on any pixel mismatch.
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};
const baseDir = resolve(opt("--base-dir"));
const smokeDir = resolve(opt("--smoke-dir"));
const baseArm = opt("--base-arm", "stock_x86");
const smokeArm = opt("--smoke-arm", "consumer_smoke_ktx2_kdf2");

const load = (dir, arm) => {
  const p = join(dir, `${arm}-raw.json`);
  if (!existsSync(p)) throw new Error(`missing ${p}`);
  return JSON.parse(readFileSync(p, "utf8"));
};
const base = load(baseDir, baseArm);
const smoke = load(smokeDir, smokeArm);

const sumKv = (lines, prefix, key) => {
  if (!Array.isArray(lines)) return "n/a";
  const sel = lines.filter((l) => l.startsWith(prefix));
  if (sel.length === 0) return "n/a";
  return sel.reduce((a, l) => {
    const m = l.match(new RegExp(`\\b${key}=(\\d+)`));
    return a + (m ? Number(m[1]) : 0);
  }, 0);
};

let mismatches = 0;
const diffNotes = [];
const rows = [];
rows.push("## Opt-in combined KBT1 + KTX2 + KDF2 consumer smoke (`third_party_upstream_pe`, Wine 11.0)");
rows.push("");
rows.push("| Workload | `stock_x86` sha256 | smoke sha256 | Parity | ktx2 first_hit | ktx2 calls | ktx2 ggo | ktx2 fallbacks | kdf2 first_hit | kdf2 calls | kdf2 submitted | kdf2 fallbacks | kdf2 bypassed | base QPC ms | smoke QPC ms |");
rows.push("| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
for (const key of Object.keys(base.workloads)) {
  const b = base.workloads[key];
  const s = smoke.workloads[key];
  if (!s) {
    rows.push(`| \`${key}\` | \`${b.guest_result.final_fb_sha256}\` | n/a | MISSING | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |`);
    mismatches++;
    continue;
  }
  const bs = b.guest_result.final_fb_sha256;
  const ss = s.guest_result.final_fb_sha256;
  const ok = bs === ss;
  if (!ok) {
    mismatches++;
    const bt = b.fb_tiles16;
    const st = s.fb_tiles16;
    if (typeof bt === "string" && typeof st === "string" && bt.length === st.length && bt.length % 8 === 0) {
      const cols = Math.round(Math.sqrt((bt.length / 8) * (4 / 3))); // 640x480 => 40x30 tiles
      const diffs = [];
      for (let i = 0; i < bt.length / 8; i++) {
        if (bt.slice(i * 8, i * 8 + 8) !== st.slice(i * 8, i * 8 + 8)) diffs.push(i);
      }
      const tx = diffs.map((i) => i % cols);
      const ty = diffs.map((i) => Math.floor(i / cols));
      diffNotes.push(
        `- \`${key}\`: ${diffs.length}/${bt.length / 8} differing 16x16 tiles` +
          (diffs.length
            ? `; px bbox x=[${Math.min(...tx) * 16}..${Math.max(...tx) * 16 + 15}] y=[${Math.min(...ty) * 16}..${Math.max(...ty) * 16 + 15}]; first tiles (tx,ty): ${diffs.slice(0, 16).map((i) => `(${i % cols},${Math.floor(i / cols)})`).join(" ")}`
            : ""),
      );
    } else {
      diffNotes.push(`- \`${key}\`: tile localization n/a (no \`fb_tiles16\` in one or both arms)`);
    }
  }
  const m = s.consumer_markers;
  const firstHit = (p) => (Array.isArray(m) ? m.filter((l) => l.startsWith(p)).length : "n/a");
  rows.push(
    `| \`${key}\` | \`${bs.slice(0, 16)}\` | \`${ss.slice(0, 16)}\` | ${ok ? "EXACT" : "MISMATCH"} | ${firstHit("KTX2_W32_FIRST_HIT")} | ${sumKv(m, "KTX2_W32_STATS", "calls")} | ${sumKv(m, "KTX2_W32_STATS", "ggo")} | ${sumKv(m, "KTX2_W32_STATS", "fallbacks")} | ${firstHit("KDF2_W32_FIRST_HIT")} | ${sumKv(m, "KDF2_W32_STATS", "calls")} | ${sumKv(m, "KDF2_W32_STATS", "submitted")} | ${sumKv(m, "KDF2_W32_STATS", "fallbacks")} | ${sumKv(m, "KDF2_W32_STATS", "bypassed")} | ${b.trial_summary?.median_ms ?? "n/a"} | ${s.trial_summary?.median_ms ?? "n/a"} |`,
  );
}
rows.push("");
rows.push(`**Pixel parity vs \`${baseArm}\`**: ${mismatches === 0 ? "`true` (all PEs EXACT)" : `\`false\` (${mismatches} mismatch/missing)`}`);
rows.push("");
if (diffNotes.length) {
  rows.push("**Mismatch localization (`TP_FB_TILES`, 16x16 FNV-1a tiles of the final framebuffer)**:");
  rows.push(...diffNotes);
  rows.push("");
}
rows.push("*(QPC columns are informational single-trial numbers for the smoke arm; the authoritative 5-arm speedups come from the main job.)*");
console.log(rows.join("\n"));
if (mismatches !== 0) {
  console.error(`CONSUMER_SMOKE_PARITY_FAIL mismatches=${mismatches}`);
  process.exit(1);
}
console.log("TP_CONSUMER_SMOKE_PARITY_OK=1");
