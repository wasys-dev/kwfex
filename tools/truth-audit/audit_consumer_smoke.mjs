// SPDX-License-Identifier: MIT
// Pure-Node zero-dependency adversarial auditor for combined KTX2+KDF2 consumer smoke artifacts.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

function parseArgs(argv) {
  const out = { smokeDir: null, baselineDir: null, altBaselineDir: null, label: "pr130_smoke" };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--smoke-dir") out.smokeDir = argv[++i];
    else if (argv[i] === "--baseline-dir") out.baselineDir = argv[++i];
    else if (argv[i] === "--alt-baseline-dir") out.altBaselineDir = argv[++i];
    else if (argv[i] === "--label") out.label = argv[++i];
  }
  return out;
}

function walkFiles(dir) {
  const results = [];
  if (!dir) return results;
  let entries = [];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return results;
  }
  for (const e of entries) {
    const full = join(dir, e.name);
    if (e.isDirectory()) results.push(...walkFiles(full));
    else if (e.isFile()) results.push(full);
  }
  return results.sort();
}

function collectMatchingLeaves(node, prefix, keyRe, out, depth = 0) {
  if (depth > 8 || node === null || node === undefined) return;
  if (typeof node !== "object") {
    if (keyRe.test(prefix)) out.push([prefix, node]);
    return;
  }
  if (Array.isArray(node)) {
    if (node.length <= 20) {
      for (let i = 0; i < node.length; i += 1) {
        collectMatchingLeaves(node[i], `${prefix}[${i}]`, keyRe, out, depth + 1);
      }
    } else if (keyRe.test(prefix)) {
      out.push([`${prefix}.length`, node.length]);
    }
    return;
  }
  for (const [k, v] of Object.entries(node)) {
    const p = prefix ? `${prefix}.${k}` : k;
    collectMatchingLeaves(v, p, keyRe, out, depth + 1);
  }
}

function collectHashes(obj) {
  const out = [];
  const walk = (n, p, d) => {
    if (d > 6 || n === null || n === undefined) return;
    if (typeof n === "string") {
      if (/(sha|hash|fnv|digest|crc)/i.test(p) && /^[0-9a-fA-F]{8,64}$/.test(n)) {
        out.push([p, n.toLowerCase()]);
      }
      return;
    }
    if (typeof n === "object" && !Array.isArray(n)) {
      for (const [k, v] of Object.entries(n)) walk(v, p ? `${p}.${k}` : k, d + 1);
    } else if (Array.isArray(n) && n.length <= 8) {
      for (let i = 0; i < n.length; i += 1) walk(n[i], `${p}[${i}]`, d + 1);
    }
  };
  walk(obj, "", 0);
  return out;
}

function detectNonZeroStat(text, labelRe) {
  const lines = text.split(/\r?\n/).filter((l) => labelRe.test(l));
  if (lines.length === 0) return { present: false, nonZero: false, lines: [] };
  let nonZero = false;
  for (const l of lines) {
    const pairs = [...l.matchAll(/([a-zA-Z0-9_]+)\s*=\s*(-?\d+)/g)];
    for (const [, k, v] of pairs) {
      const num = Number(v);
      if (/(calls|hits|drawn|glyphs|cmds|kpf1|ops|queued|flushed|pixels|runs|batches|dispatch|entries)/i.test(k) && num > 0) {
        nonZero = true;
      }
    }
  }
  return { present: true, nonZero, lines };
}

const args = parseArgs(process.argv.slice(2));
if (!args.smokeDir) {
  console.error("Usage: audit_consumer_smoke.mjs --smoke-dir <dir> [--baseline-dir <dir>] [--label <name>]");
  process.exit(2);
}

const smokeFiles = walkFiles(args.smokeDir);
const outLines = [];
outLines.push(`## 5. ADVERSARIAL CONSUMER SMOKE AUDIT (\`${args.label}\`)`);
outLines.push("");
outLines.push(`- **Files in artifact**: ${smokeFiles.length}`);
for (const f of smokeFiles) {
  const sz = statSync(f).size;
  outLines.push(`  - \`${relative(args.smokeDir, f)}\` (${sz} B)`);
}
outLines.push("");

// --- Parse baseline hashes from #130 report ---
const baselineByWk = {};
if (args.baselineDir) {
  const baseFiles = walkFiles(args.baselineDir).filter((f) => /\.json$/i.test(f));
  const rep = baseFiles.find((f) => /proton11_multisub_profile_report\.json$/i.test(f))
    ?? baseFiles.find((f) => /real_app_profile_report\.json$/i.test(f))
    ?? baseFiles.find((f) => /proton.*\.json$/i.test(f))
    ?? baseFiles[0];
  if (rep) {
    const data = JSON.parse(readFileSync(rep, "utf8"));
    const wks = data.workloads ?? {};
    for (const [wk, w] of Object.entries(wks)) {
      baselineByWk[wk] = {
        baseline: collectHashes(w.baseline ?? {}),
        autobatch: collectHashes(w.autobatch ?? {}),
        coarse: collectHashes(w.coarse ?? {}),
      };
    }
    outLines.push(`- **Baseline JSON**: \`${relative(args.baselineDir, rep)}\` (${Object.keys(baselineByWk).length} workloads)`);
    for (const [wk, info] of Object.entries(baselineByWk)) {
      if (info.baseline.length > 0) {
        const s = info.baseline.slice(0, 4).map(([k, v]) => `${k}=${v.slice(0, 16)}`).join(", ");
        outLines.push(`  - base \`${wk}\`: ${s}`);
      }
    }
  } else {
    outLines.push("- **Baseline JSON**: MISSING");
  }
  outLines.push("");
}

// --- Parse optional Wine 11.0 alt baseline hashes (e.g. #129 third_party_pe_report.json) ---
const altBaselineByWk = {};
if (args.altBaselineDir) {
  const altFiles = walkFiles(args.altBaselineDir).filter((f) => /\.json$/i.test(f));
  const altRep = altFiles.find((f) => /third_party_pe_report\.json$/i.test(f)) ?? altFiles[0];
  if (altRep) {
    const data = JSON.parse(readFileSync(altRep, "utf8"));
    const wks = data.workloads ?? {};
    for (const [wk, w] of Object.entries(wks)) {
      const stockObj = w.arms?.stock_x86 ?? w.baseline ?? {};
      const hashes = collectHashes(stockObj);
      if (hashes.length > 0) altBaselineByWk[wk] = hashes;
    }
    outLines.push(`- **Alt Wine 11.0 FT2.13.3 Baseline**: \`${relative(args.altBaselineDir, altRep)}\` (${Object.keys(altBaselineByWk).length} workloads)`);
    outLines.push("");
  }
}

// --- Audit stderr/text logs ---
const textFiles = smokeFiles.filter((f) => /\.(txt|log|out|err)$/i.test(f));
const ktx2StatsLines = [];
const kdf2StatsLines = [];
const ktx2FirstHits = [];
const kdf2FirstHits = [];
const interestRe = /KTX2|KDF2|W32_STATS|W32_FIRST_HIT|Z2_AUTOBATCH|Z2_VTABLE|POST_ACCEPT|EXEC_FAULT|ro_mutated|parent_untouched|PROTON_COMBINED|SIGSEGV|FATAL|panic/i;

outLines.push("### Stderr / Text Log Forensics");
outLines.push("```text");
for (const f of textFiles) {
  const rel = relative(args.smokeDir, f);
  const txt = readFileSync(f, "utf8");
  const allLines = txt.split(/\r?\n/);
  const matched = allLines.filter((l) => interestRe.test(l));
  const k2 = allLines.filter((l) => /KTX2_W32_STATS/i.test(l));
  const kf = allLines.filter((l) => /KDF2_W32_STATS/i.test(l));
  const k2f = allLines.filter((l) => /KTX2_W32_FIRST_HIT/i.test(l));
  const kff = allLines.filter((l) => /KDF2_W32_FIRST_HIT/i.test(l));
  for (const l of k2) ktx2StatsLines.push({ rel, line: l });
  for (const l of kf) kdf2StatsLines.push({ rel, line: l });
  for (const l of k2f) ktx2FirstHits.push(`${rel}: ${l}`);
  for (const l of kff) kdf2FirstHits.push(`${rel}: ${l}`);
  if (matched.length === 0) {
    outLines.push(`${rel}: (0 matching lines; total_lines=${allLines.length})`);
  } else {
    outLines.push(`${rel}: (${matched.length} matching lines; total_lines=${allLines.length})`);
    for (const l of matched.slice(0, 60)) outLines.push(`  ${l}`);
    if (matched.length > 60) outLines.push(`  ... (${matched.length - 60} more omitted)`);
  }
}
outLines.push("```");
outLines.push("");

// --- Audit JSON files ---
const jsonFiles = smokeFiles.filter((f) => /\.json$/i.test(f));
const jsonKeyRe = /(ktx2|kdf2|slice|pfR|pfW|pf$|pagefault|page_fault|bound|dtlb|halt|exit|code|kind|parity|sha|fnv|digest|hash|ro_mutated|parent_untouched|error|violat|calls|queued|flushed|batches|dib|elapsed|wall_ms|qpc_ms|status|arm|workload)/i;
const smokeHashes = [];
let jsonKtx2NonZero = false;
let jsonKdf2NonZero = false;
let jsonKtx2Present = false;
let jsonKdf2Present = false;
let ktx2LeakedSlots = 0;
let ktx2LeakSeen = false;
const ktx2LeakByFile = [];
const sliceTelemetry = [];

outLines.push("### JSON Stats & Hash Forensics");
outLines.push("```text");
for (const f of jsonFiles) {
  const rel = relative(args.smokeDir, f);
  let data;
  try {
    data = JSON.parse(readFileSync(f, "utf8"));
  } catch (err) {
    outLines.push(`${rel}: PARSE_ERROR ${err.message}`);
    continue;
  }
  const leaves = [];
  collectMatchingLeaves(data, "", jsonKeyRe, leaves);
  if (/-t0-stats\.coarse\.json$/i.test(rel) || /-glyph-probe-stats\.coarse\.json$/i.test(rel) || /-t0-stats\.ktx2_kdf2\.json$/i.test(rel)) {
    const c = data?.coarse?.byOp?.KTX2_LOAD_FONT_MEM1?.commits;
    const d = data?.coarse?.byOp?.KTX2_DONE_FACE_MEM1?.calls ?? 0;
    if (typeof c === "number") {
      ktx2LeakSeen = true;
      const delta = c - d;
      ktx2LeakedSlots += delta;
      ktx2LeakByFile.push({ rel, load: c, done: d, delta });
    }
  }
  // Track host_slices / dtlbPreRefillHits / dtlbPostRefillHits per workload stats file
  let hostSlices = null;
  let preRefill = null;
  let postRefill = null;
  let kdf2Ops = 0;
  for (const [k, v] of leaves) {
    if (typeof v !== "number") continue;
    if (/(^|\.)(hostPageSliceCalls|host_slices)$/i.test(k)) hostSlices = (hostSlices ?? 0) + v;
    else if (/dtlbPreRefillHits$/i.test(k)) preRefill = (preRefill ?? 0) + v;
    else if (/dtlbPostRefillHits$/i.test(k)) postRefill = (postRefill ?? 0) + v;
    else if (/kdf2.*(calls|commits)$/i.test(k) && !/error|fail|miss|skip|fallback/i.test(k)) kdf2Ops += v;
  }
  if (hostSlices === null) {
    const r = leaves.find(([k, v]) => typeof v === "number" && /(^|\.)hostReadSlices$/i.test(k))?.[1];
    const w = leaves.find(([k, v]) => typeof v === "number" && /(^|\.)hostWriteSlices$/i.test(k))?.[1];
    if (r !== undefined || w !== undefined) hostSlices = (r ?? 0) + (w ?? 0);
  }
  if (hostSlices !== null || preRefill !== null || postRefill !== null) {
    sliceTelemetry.push({ rel, hostSlices: hostSlices ?? 0, preRefill, postRefill, kdf2Ops });
  }
  outLines.push(`${rel}: (${leaves.length} matching fields)`);
  for (const [k, v] of leaves.slice(0, 120)) {
    outLines.push(`  ${k}=${JSON.stringify(v)}`);
    if (/ktx2/i.test(k)) {
      jsonKtx2Present = true;
      if (typeof v === "number" && v > 0 && /(calls|hits|drawn|glyphs|cmds|kpf1|ops|queued|flushed|pixels|runs|batches|dispatch|entries|slices)/i.test(k) && !/error|fail|miss|skip|fallback/i.test(k)) jsonKtx2NonZero = true;
    }
    if (/kdf2/i.test(k)) {
      jsonKdf2Present = true;
      if (typeof v === "number" && v > 0 && /(calls|hits|drawn|glyphs|cmds|kpf1|ops|queued|flushed|pixels|runs|batches|dispatch|entries|slices)/i.test(k) && !/error|fail|miss|skip|fallback/i.test(k)) jsonKdf2NonZero = true;
    }
  }
  if (leaves.length > 120) outLines.push(`  ... (${leaves.length - 120} more omitted)`);
  for (const [hk, hv] of collectHashes(data)) {
    smokeHashes.push({ file: rel, key: hk, value: hv });
  }
}
outLines.push("```");
outLines.push("");

// --- Cross-check pixel SHA-256 / FNV parity vs baseline ---
outLines.push("### Pixel SHA-256 / Hash Parity Check vs Baseline JSON");
if (smokeHashes.length === 0) {
  outLines.push("- **WARNING**: Zero hash/SHA-256 fields found inside smoke JSON artifacts!");
} else {
  outLines.push("| Smoke File | Key | Smoke Hash | Baseline Match |");
  outLines.push("| --- | --- | --- | --- |");
  for (const sh of smokeHashes) {
    let match = "NO_MATCH";
    for (const [wk, info] of Object.entries(baselineByWk)) {
      const hit = info.baseline.find(([, bv]) => bv === sh.value || bv.startsWith(sh.value) || sh.value.startsWith(bv));
      if (hit) {
        match = `EXACT_BASE(${wk}:${hit[0]})`;
        break;
      }
    }
    if (match === "NO_MATCH" && Object.keys(altBaselineByWk).length > 0) {
      for (const [wk, altHashes] of Object.entries(altBaselineByWk)) {
        const hit = altHashes.find(([, bv]) => bv === sh.value || bv.startsWith(sh.value) || sh.value.startsWith(bv));
        if (hit) {
          match = `EXACT_WINE11_FT2133(${wk}:${hit[0]})`;
          break;
        }
      }
    }
    if (match === "NO_MATCH" && sh.file.toLowerCase().includes("tp")) {
      match = "NO_BASE_MATCH_CHECK_WK";
    }
    outLines.push(`| \`${sh.file}\` | \`${sh.key}\` | \`${sh.value.slice(0, 24)}\` | \`${match}\` |`);
  }
}
outLines.push("");

// --- Parse per-line stats for strict verdict flags ---
function parseKv(line) {
  const kv = {};
  for (const [, k, v] of line.matchAll(/([a-zA-Z0-9_]+)\s*=\s*(-?\d+)/g)) {
    kv[k] = Number(v);
  }
  return kv;
}

const ktx2Text = ktx2StatsLines.map((x) => `${x.rel}: ${x.line}`).join("\n");
const kdf2Text = kdf2StatsLines.map((x) => `${x.rel}: ${x.line}`).join("\n");
const ktx2Std = detectNonZeroStat(ktx2Text, /KTX2_W32_STATS/i);
const kdf2Std = detectNonZeroStat(kdf2Text, /KDF2_W32_STATS/i);

const ktx2Main = ktx2StatsLines.filter((x) => !/-init-stderr\.txt$/i.test(x.rel));
let ktx2AllPesHit = ktx2Main.length > 0;
const ktx2FallbackPes = [];
for (const entry of ktx2Main) {
  const kv = parseKv(entry.line);
  const calls = kv.calls ?? 0;
  const hits = (kv.face_hits ?? 0) + (kv.ggo ?? 0);
  const fb = kv.fallbacks ?? 0;
  if (!(hits > 0 && fb < calls)) {
    ktx2AllPesHit = false;
    ktx2FallbackPes.push(`${entry.rel}(calls=${calls},hits=${hits},fb=${fb})`);
  }
}

let kdf2LiveSubmitted = 0;
let kdf2UnaccountedEntries = 0;
const kdf2LastRcs = [];
for (const entry of kdf2StatsLines) {
  const kv = parseKv(entry.line);
  const sub = kv.submitted ?? 0;
  const byp = kv.bypassed ?? 0;
  const fb = kv.fallbacks ?? 0;
  const ops = (kv.patblt ?? 0) + (kv.lineto ?? 0) + (kv.rect ?? 0) + (kv.ellipse ?? 0) + (kv.roundrect ?? 0) + (kv.poly ?? 0) + (kv.grad ?? 0);
  kdf2LiveSubmitted += sub;
  const accounted = sub + byp + fb;
  if (ops > accounted) kdf2UnaccountedEntries += (ops - accounted);
  if (kv.last_rc !== undefined && kv.last_rc !== 0) kdf2LastRcs.push(`${entry.rel}:${kv.last_rc}`);
}

const ktx2FirstHitPids = new Set();
const ktx2StatsPids = new Set();
const ktx2UnexitedByStem = new Map();
for (const entry of ktx2FirstHits) {
  const m = entry.match(/pid=(\d+)/);
  if (m) ktx2FirstHitPids.add(m[1]);
}
for (const entry of ktx2StatsLines) {
  const m = entry.line.match(/pid=(\d+)/);
  if (m) ktx2StatsPids.add(m[1]);
}
const ktx2ExitedPids = [...ktx2StatsPids].sort((a, b) => Number(a) - Number(b));
const ktx2UnexitedPids = [...ktx2FirstHitPids].filter((p) => !ktx2StatsPids.has(p)).sort((a, b) => Number(a) - Number(b));
const ktx2UnexitedSet = new Set(ktx2UnexitedPids);
for (const entry of ktx2FirstHits) {
  const m = entry.match(/pid=(\d+)/);
  if (!m || !ktx2UnexitedSet.has(m[1])) continue;
  const stem = entry.split(":")[0].replace(/-stderr\.txt$/i, "");
  if (!ktx2UnexitedByStem.has(stem)) ktx2UnexitedByStem.set(stem, new Set());
  ktx2UnexitedByStem.get(stem).add(m[1]);
}
let ktx2ExitedPeDelta = 0;
let ktx2DaemonPeDelta = 0;
const ktx2LeakDisplay = ktx2LeakByFile.map((x) => {
  const stem = x.rel.replace(/-stats\.[^/]+$/i, "");
  const uPids = ktx2UnexitedByStem.has(stem) ? [...ktx2UnexitedByStem.get(stem)].sort((a, b) => Number(a) - Number(b)) : [];
  if (uPids.length > 0) {
    ktx2DaemonPeDelta += x.delta;
    return `${x.rel}(load=${x.load},done=${x.done},delta=${x.delta},unexited_pids=[${uPids.join(",")}])`;
  }
  ktx2ExitedPeDelta += x.delta;
  return `${x.rel}(load=${x.load},done=${x.done},delta=${x.delta},exited_only=true)`;
});

outLines.push("### Brutally Honest Combined-Hook Verdict");
outLines.push(`- **KTX2_W32_FIRST_HIT**: \`count=${ktx2FirstHits.length}\`${ktx2FirstHits.length > 0 ? ` (${ktx2FirstHits.slice(0, 5).join("; ")})` : ""}`);
outLines.push(`- **KTX2 PID exit check**: \`exited_pids=[${ktx2ExitedPids.join(",")}]\` \`unexited_pids=[${ktx2UnexitedPids.join(",")}]\` \`exited_pe_delta=${ktx2LeakSeen ? ktx2ExitedPeDelta : "n/a"}\` \`unexited_pe_delta=${ktx2LeakSeen ? ktx2DaemonPeDelta : "n/a"}\`${ktx2UnexitedPids.length > 0 ? " (unexited PIDs may be live Wine daemons holding faces at snapshot)" : ""}`);
outLines.push(`- **KDF2_W32_FIRST_HIT**: \`count=${kdf2FirstHits.length}\`${kdf2FirstHits.length > 0 ? ` (${kdf2FirstHits.slice(0, 5).join("; ")})` : ""}`);
outLines.push(`- **KTX2_W32_STATS in stderr**: \`present=${ktx2Std.present}\` \`count=${ktx2StatsLines.length}\` \`nonZero=${ktx2Std.nonZero}\``);
outLines.push(`- **KDF2_W32_STATS in stderr**: \`present=${kdf2Std.present}\` \`count=${kdf2StatsLines.length}\` \`nonZero=${kdf2Std.nonZero}\``);
outLines.push(`- **KTX2 in stats JSON**: \`present=${jsonKtx2Present}\` \`nonZero=${jsonKtx2NonZero}\``);
outLines.push(`- **KDF2 in stats JSON**: \`present=${jsonKdf2Present}\` \`nonZero=${jsonKdf2NonZero}\``);
outLines.push(`- **ktx2_all_pes_hit**: \`${ktx2AllPesHit}\` (checked=${ktx2Main.length}${ktx2FallbackPes.length > 0 ? `, fallback_only=[${ktx2FallbackPes.join(", ")}]` : ""})`);
outLines.push(`- **ktx2_leaked_face_slots**: \`${ktx2LeakSeen ? ktx2LeakedSlots : "n/a"}\` (\`exited_pe_delta=${ktx2LeakSeen ? ktx2ExitedPeDelta : "n/a"}\`, \`unexited_pe_delta=${ktx2LeakSeen ? ktx2DaemonPeDelta : "n/a"}\`, sum of \`LOAD_FONT.commits - DONE_FACE.calls\`${ktx2LeakDisplay.length > 0 ? `; per_pe=[${ktx2LeakDisplay.join(", ")}]` : ""})`);
outLines.push(`- **kdf2_live_submitted**: \`${kdf2LiveSubmitted}\` (\`kdf2_live_submitted_gt_0=${kdf2LiveSubmitted > 0}\`, \`kdf2_unaccounted_entries=${kdf2UnaccountedEntries}\`${kdf2LastRcs.length > 0 ? `, \`nonzero_last_rc=[${kdf2LastRcs.join(", ")}]\`` : ""})`);
const sliceAlerts = sliceTelemetry.filter((s) => s.hostSlices > 100 || (s.preRefill ?? 0) > 0);
if (sliceTelemetry.length > 0) {
  const summary = sliceTelemetry.map((s) => `${s.rel}(slices=${s.hostSlices},pre=${s.preRefill ?? "n/a"},post=${s.postRefill ?? "n/a"},kdf2=${s.kdf2Ops})`).join("; ");
  outLines.push(`- **host_slices / DTLB refill telemetry**: ${summary}`);
  if (sliceAlerts.length > 0) {
    outLines.push(`- **HOST_SLICE_ALERT**: \`${sliceAlerts.length}\` file(s) with \`hostSlices > 100\` or \`dtlbPreRefillHits > 0\` -> ${sliceAlerts.map((s) => `${s.rel}(slices=${s.hostSlices},pre=${s.preRefill ?? "n/a"})`).join(", ")}`);
  }
} else {
  outLines.push("- **host_slices / DTLB refill telemetry**: `n/a` (not emitted in JSON stats)");
}
outLines.push(`- **KTX2_HOOK_FIRED**: \`${(ktx2Std.nonZero || jsonKtx2NonZero) ? "YES" : "NO (0 or absent — DO NOT CLAIM FIRING)"}\``);
outLines.push(`- **KDF2_HOOK_FIRED**: \`${(kdf2Std.nonZero || jsonKdf2NonZero || kdf2LiveSubmitted > 0) ? "YES" : "NO (0 or absent — DO NOT CLAIM FIRING)"}\``);
outLines.push("");

process.stdout.write(`${outLines.join("\n")}\n`);
