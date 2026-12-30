// SPDX-License-Identifier: MIT
// Coherent dense vertex-shader input @location(N) remapper for ABI 10 DXVK 1.10.3
// diagnostic overlay (ZERO edits to pithings/unkernel, ZERO clamping/dropping of live inputs!).
//
// Invariants:
//   - Inspects ONLY @vertex entry-point parameter inputs (direct params + structs
//     referenced by params). NEVER mutates VS return/output structs or FS inputs.
//   - Distinguishes DECLARED vs STATICALLY USED VS input @location(N) conservatively:
//     if an input struct parameter is passed wholesale to a call / copied / returned,
//     ALL its members are conservatively marked live (NEVER dropped!).
//   - Only provably unreferenced (dead) declarations (e.g. DXVK D3D9's unused dummy
//     zero-stride binding-16 semantic slots) may be pruned when live count <= maxVattr.
//   - If a struct type is shared between VS input AND return/output, clones it
//     as __kw_vin_<Name> for the input parameter so output locations stay exact.
//   - Hard gate: if LIVE attribute count > maxVertexAttributes, returns
//     { abort: true, ... } cleanly — NEVER clamps or discards a live attribute!

function findMatchingBrace(src, openIdx) {
  let depth = 0;
  for (let i = openIdx; i < src.length; ++i) {
    if (src[i] === "{") depth++;
    else if (src[i] === "}") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function findMatchingParen(src, openIdx) {
  let depth = 0;
  for (let i = openIdx; i < src.length; ++i) {
    if (src[i] === "(") depth++;
    else if (src[i] === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopLevelCommas(s) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < s.length; ++i) {
    const ch = s[i];
    if (ch === "(" || ch === "<" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === ">" || ch === "]" || ch === "}") depth = Math.max(0, depth - 1);
    else if (ch === "," && depth === 0) {
      out.push(s.slice(start, i));
      start = i + 1;
    }
  }
  out.push(s.slice(start));
  return out;
}

function extractLocNumbers(text) {
  const out = [];
  const re = /@location\(\s*(\d+)\s*\)/g;
  let m;
  while ((m = re.exec(text)) !== null) out.push(Number(m[1]));
  return out;
}

function parseStructMembers(body) {
  const members = [];
  for (const rawPart of splitTopLevelCommas(body)) {
    const part = rawPart.trim();
    if (!part) continue;
    const locM = /@location\(\s*(\d+)\s*\)/.exec(part);
    const nameM = /([A-Za-z_]\w*)\s*:/.exec(part.replace(/@[A-Za-z_]\w*(?:\([^)]*\))?/g, " "));
    members.push({
      raw: rawPart,
      name: nameM ? nameM[1] : null,
      location: locM ? Number(locM[1]) : null,
    });
  }
  return members;
}

/**
 * Parses the @vertex entry-point signature, body span, params, referenced input
 * struct names, and return type name (if any).
 */
export function parseVertexEntry(wgsl) {
  const m = /@vertex\b[\s\S]*?\bfn\s+([A-Za-z_]\w*)\s*\(/.exec(wgsl);
  if (!m) return null;
  const openParen = m.index + m[0].length - 1;
  const closeParen = findMatchingParen(wgsl, openParen);
  if (closeParen < 0) return null;
  const paramsStr = wgsl.slice(openParen + 1, closeParen);
  const afterParen = wgsl.slice(closeParen + 1);
  const retMatch = /^\s*->\s*(?:@[A-Za-z_]\w*(?:\([^)]*\))?\s*)*([A-Za-z_]\w*)/.exec(afterParen);
  const returnType = retMatch ? retMatch[1] : null;
  const bodyOpenRel = afterParen.indexOf("{");
  const bodyOpen = bodyOpenRel >= 0 ? closeParen + 1 + bodyOpenRel : -1;
  const bodyClose = bodyOpen >= 0 ? findMatchingBrace(wgsl, bodyOpen) : -1;
  const body = bodyOpen >= 0 && bodyClose > bodyOpen ? wgsl.slice(bodyOpen + 1, bodyClose) : "";

  const structDecls = new Map();
  const sRe = /\bstruct\s+([A-Za-z_]\w*)\s*\{/g;
  let sm;
  while ((sm = sRe.exec(wgsl)) !== null) {
    const braceOpen = sm.index + sm[0].length - 1;
    const braceClose = findMatchingBrace(wgsl, braceOpen);
    if (braceClose > braceOpen) {
      const inner = wgsl.slice(braceOpen + 1, braceClose);
      structDecls.set(sm[1], {
        name: sm[1],
        start: sm.index,
        open: braceOpen,
        close: braceClose,
        members: parseStructMembers(inner),
      });
    }
  }

  const params = [];
  const inputStructs = new Set();
  for (const rawPart of splitTopLevelCommas(paramsStr)) {
    const part = rawPart.trim();
    if (!part) continue;
    const colon = part.indexOf(":");
    if (colon < 0) continue;
    const lhs = part.slice(0, colon).trim();
    const ty = part.slice(colon + 1).trim();
    const locM = /@location\(\s*(\d+)\s*\)/.exec(lhs);
    const paramName = /([A-Za-z_]\w*)\s*$/.exec(lhs)?.[1] ?? null;
    const tyIdent = /^([A-Za-z_]\w*)/.exec(ty)?.[1] ?? null;
    const isStruct = Boolean(tyIdent && structDecls.has(tyIdent));
    if (isStruct) inputStructs.add(tyIdent);
    params.push({
      raw: rawPart,
      name: paramName,
      typeIdent: tyIdent,
      isStruct,
      location: locM ? Number(locM[1]) : null,
    });
  }

  return {
    fnName: m[1],
    openParen,
    closeParen,
    paramsStr,
    params,
    body,
    returnType,
    structDecls,
    inputStructs,
  };
}

/**
 * Extracts all vertex-shader DECLARED input @location(N) numbers (sorted, unique).
 */
export function extractVertexInputLocations(wgsl) {
  const entry = parseVertexEntry(wgsl);
  if (!entry) return [];
  const locs = new Set(extractLocNumbers(entry.paramsStr));
  for (const name of entry.inputStructs) {
    const st = entry.structDecls.get(name);
    for (const n of extractLocNumbers(wgsl.slice(st.open, st.close + 1))) locs.add(n);
  }
  return [...locs].sort((a, b) => a - b);
}

/**
 * Conservatively extracts vertex-shader STATICALLY USED input @location(N) numbers.
 * If a struct param is ever used without `.member` access (e.g. passed to a helper,
 * copied, or returned), ALL members of that struct are marked live!
 */
export function extractUsedVertexInputLocations(wgsl) {
  const entry = parseVertexEntry(wgsl);
  if (!entry) return [];
  const used = new Set();
  const body = entry.body;

  for (const p of entry.params) {
    if (!p.name) {
      if (p.location !== null) used.add(p.location);
      continue;
    }
    if (p.location !== null) {
      const idRe = new RegExp(`\\b${p.name}\\b`);
      if (idRe.test(body)) used.add(p.location);
      continue;
    }
    if (p.isStruct) {
      const st = entry.structDecls.get(p.typeIdent);
      const idRe = new RegExp(`\\b${p.name}\\b(?!\\s*\\.)`);
      if (idRe.test(body)) {
        // Whole-struct use -> conservatively keep every @location member live!
        for (const mem of st.members) if (mem.location !== null) used.add(mem.location);
      } else {
        for (const mem of st.members) {
          if (mem.location === null || !mem.name) continue;
          const mRe = new RegExp(`\\b${p.name}\\s*\\.\\s*${mem.name}\\b`);
          if (mRe.test(body)) used.add(mem.location);
        }
      }
    }
  }
  return [...used].sort((a, b) => a - b);
}

/**
 * Extracts all vertex-shader OUTPUT @location(N) numbers (for telemetry/invariants).
 */
export function extractVertexOutputLocations(wgsl) {
  const entry = parseVertexEntry(wgsl);
  if (!entry || !entry.returnType || !entry.structDecls.has(entry.returnType)) return [];
  const st = entry.structDecls.get(entry.returnType);
  return [...new Set(extractLocNumbers(wgsl.slice(st.open, st.close + 1)))].sort((a, b) => a - b);
}

/**
 * Builds a coherent dense remap map (oldLoc -> 0..K-1) for ALL live WGSL VS inputs.
 * Non-referenced pipeline attributes and provably dead WGSL input declarations are
 * listed in `deadPipeLocs` / `deadWgslLocs`.
 * HARD GATE: aborts cleanly if live count > maxVertexAttributes (ZERO clamping/dropping!).
 */
export function buildDenseLocationMap(pipelineLocations, wgslDeclaredLocations, maxVertexAttributes = 16, wgslUsedLocations = null) {
  const pList = [...new Set((pipelineLocations || []).map(Number).filter(Number.isFinite))].sort((a, b) => a - b);
  const wDecl = [...new Set((wgslDeclaredLocations || []).map(Number).filter(Number.isFinite))].sort((a, b) => a - b);
  const wUsed = wgslUsedLocations === null
    ? wDecl
    : [...new Set((wgslUsedLocations || []).map(Number).filter(Number.isFinite))].sort((a, b) => a - b);

  // Live locations are strictly the VS's statically used input locations!
  // Wait: if wDecl is empty (unparseable WGSL), fall back conservatively to pipelineLocations.
  const live = wDecl.length > 0 ? wUsed : pList;
  const maxAnyLocation = Math.max(
    -1,
    ...(pList.length ? pList : [-1]),
    ...(wDecl.length ? wDecl : [-1]),
  );
  const liveCount = live.length;
  const liveSet = new Set(live);
  const deadPipeLocs = pList.filter((l) => !liveSet.has(l));
  const deadWgslLocs = wDecl.filter((l) => !liveSet.has(l));

  if (maxAnyLocation < maxVertexAttributes) {
    return {
      needed: false,
      abort: false,
      map: null,
      live,
      liveCount,
      maxLocation: maxAnyLocation,
      deadPipeLocs,
      deadWgslLocs,
    };
  }
  if (liveCount > maxVertexAttributes) {
    return {
      needed: true,
      abort: true,
      reason: `live_vertex_attributes_exceed_limit:${liveCount}>${maxVertexAttributes}`,
      map: null,
      live,
      liveCount,
      maxLocation: maxAnyLocation,
      deadPipeLocs,
      deadWgslLocs,
    };
  }
  const map = {};
  live.forEach((oldLoc, idx) => {
    map[oldLoc] = idx;
  });
  return {
    needed: true,
    abort: false,
    map,
    live,
    liveCount,
    maxLocation: maxAnyLocation,
    deadPipeLocs,
    deadWgslLocs,
  };
}

function rewriteMemberOrParamList(text, map, pruneSet) {
  const parts = splitTopLevelCommas(text);
  const kept = [];
  for (const raw of parts) {
    const t = raw.trim();
    if (!t) continue;
    const locM = /@location\(\s*(\d+)\s*\)/.exec(t);
    if (locM) {
      const oldLoc = Number(locM[1]);
      if (pruneSet.has(oldLoc)) continue;
      if (Object.hasOwn(map, oldLoc)) {
        kept.push(raw.replace(/@location\(\s*\d+\s*\)/, `@location(${map[oldLoc]})`));
        continue;
      }
    }
    kept.push(raw);
  }
  return kept.join(",");
}

/**
 * Remaps ONLY vertex-shader INPUT @location(N) declarations according to `map`,
 * optionally pruning provably dead (unreferenced) @location declarations in `pruneDeadLocs`.
 * Clones any input struct shared with the return type as `__kw_vin_<Name>` so outputs stay exact.
 */
export function remapVertexInputWgsl(wgsl, map, pruneDeadLocs = []) {
  const pruneSet = new Set((pruneDeadLocs || []).map(Number).filter(Number.isFinite));
  if ((!map || Object.keys(map).length === 0) && pruneSet.size === 0) return wgsl;
  const entry = parseVertexEntry(wgsl);
  if (!entry) return wgsl;

  const sharedStructs = new Set();
  const nonSharedStructs = new Set();
  for (const name of entry.inputStructs) {
    if (name === entry.returnType) sharedStructs.add(name);
    else nonSharedStructs.add(name);
  }

  const edits = [];
  const clonedDefs = [];
  let newParams = rewriteMemberOrParamList(entry.paramsStr, map || {}, pruneSet);

  for (const name of sharedStructs) {
    const st = entry.structDecls.get(name);
    const cloneName = `__kw_vin_${name}`;
    const inner = wgsl.slice(st.open + 1, st.close);
    const remappedInner = rewriteMemberOrParamList(inner, map || {}, pruneSet);
    clonedDefs.push(`struct ${cloneName} {${remappedInner}}\n`);
    newParams = newParams.replace(new RegExp(`(:\\s*)${name}\\b`, "g"), `$1${cloneName}`);
  }

  if (newParams !== entry.paramsStr) {
    edits.push({ start: entry.openParen + 1, end: entry.closeParen, text: newParams });
  }

  for (const name of nonSharedStructs) {
    const st = entry.structDecls.get(name);
    const inner = wgsl.slice(st.open + 1, st.close);
    const nextInner = rewriteMemberOrParamList(inner, map || {}, pruneSet);
    if (nextInner !== inner) edits.push({ start: st.open + 1, end: st.close, text: nextInner });
  }

  edits.sort((a, b) => b.start - a.start);
  let out = wgsl;
  for (const e of edits) {
    out = out.slice(0, e.start) + e.text + out.slice(e.end);
  }
  if (clonedDefs.length > 0) {
    out = `${clonedDefs.join("")}\n${out}`;
  }
  return out;
}
