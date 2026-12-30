// SPDX-License-Identifier: MIT
// Coherent dense vertex-shader input @location(N) remapper for ABI 10 DXVK 1.10.3
// diagnostic overlay (ZERO edits to pithings/unkernel, ZERO clamping/dropping!).
//
// Invariants:
//   - Inspects ONLY @vertex entry-point parameter inputs (direct params + structs
//     referenced by params). NEVER mutates VS return/output structs or FS inputs.
//   - If a struct type is shared between VS input AND return/output, clones it
//     as __kw_vin_<Name> for the input parameter so output locations stay exact.
//   - Hard gate: if unique live attribute count > maxVertexAttributes, returns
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

/**
 * Parses the @vertex entry-point signature, returning parameter span, referenced
 * input struct names, and return type name (if any).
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
  const structDecls = new Map();
  const sRe = /\bstruct\s+([A-Za-z_]\w*)\s*\{/g;
  let sm;
  while ((sm = sRe.exec(wgsl)) !== null) {
    const braceOpen = sm.index + sm[0].length - 1;
    const braceClose = findMatchingBrace(wgsl, braceOpen);
    if (braceClose > braceOpen) {
      structDecls.set(sm[1], { name: sm[1], start: sm.index, open: braceOpen, close: braceClose });
    }
  }
  const inputStructs = new Set();
  for (const part of splitTopLevelCommas(paramsStr)) {
    const colon = part.indexOf(":");
    if (colon < 0) continue;
    const ty = part.slice(colon + 1).trim().replace(/,$/, "").trim();
    const ident = /^([A-Za-z_]\w*)/.exec(ty)?.[1];
    if (ident && structDecls.has(ident)) inputStructs.add(ident);
  }
  return {
    fnName: m[1],
    openParen,
    closeParen,
    paramsStr,
    returnType,
    structDecls,
    inputStructs,
  };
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

/**
 * Extracts all vertex-shader INPUT @location(N) numbers (sorted, unique).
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
 * Extracts all vertex-shader OUTPUT @location(N) numbers (for telemetry/invariants).
 */
export function extractVertexOutputLocations(wgsl) {
  const entry = parseVertexEntry(wgsl);
  if (!entry || !entry.returnType || !entry.structDecls.has(entry.returnType)) return [];
  const st = entry.structDecls.get(entry.returnType);
  return [...new Set(extractLocNumbers(wgsl.slice(st.open, st.close + 1)))].sort((a, b) => a - b);
}

/**
 * Builds a coherent dense remap map (oldLoc -> 0..K-1) across pipeline vertex
 * attribute descriptions and WGSL vertex inputs.
 * HARD GATE: aborts cleanly if live attribute count > maxVertexAttributes!
 */
export function buildDenseLocationMap(pipelineLocations, wgslInputLocations, maxVertexAttributes = 16) {
  const pSet = new Set((pipelineLocations || []).map(Number).filter(Number.isFinite));
  const wSet = new Set((wgslInputLocations || []).map(Number).filter(Number.isFinite));
  const union = [...new Set([...pSet, ...wSet])].sort((a, b) => a - b);
  const maxLocation = union.length > 0 ? union[union.length - 1] : -1;
  const liveCount = union.length;

  if (maxLocation < maxVertexAttributes) {
    return { needed: false, abort: false, map: null, union, liveCount, maxLocation };
  }
  if (liveCount > maxVertexAttributes) {
    return {
      needed: true,
      abort: true,
      reason: `live_vertex_attributes_exceed_limit:${liveCount}>${maxVertexAttributes}`,
      map: null,
      union,
      liveCount,
      maxLocation,
    };
  }
  const map = {};
  union.forEach((oldLoc, idx) => {
    map[oldLoc] = idx;
  });
  return { needed: true, abort: false, map, union, liveCount, maxLocation };
}

function rewriteLocations(text, map) {
  return text.replace(/@location\(\s*(\d+)\s*\)/g, (all, raw) => {
    const oldLoc = Number(raw);
    if (Object.hasOwn(map, oldLoc)) return `@location(${map[oldLoc]})`;
    return all;
  });
}

/**
 * Remaps ONLY vertex-shader INPUT @location(N) declarations according to `map`.
 * If an input struct is also the @vertex return type (or referenced in the return
 * type), it is cloned as `__kw_vin_<Name>` so output locations stay untouched.
 */
export function remapVertexInputWgsl(wgsl, map) {
  if (!map || Object.keys(map).length === 0) return wgsl;
  const entry = parseVertexEntry(wgsl);
  if (!entry) return wgsl;

  const sharedStructs = new Set();
  const nonSharedStructs = new Set();
  for (const name of entry.inputStructs) {
    if (name === entry.returnType) sharedStructs.add(name);
    else nonSharedStructs.add(name);
  }

  // Apply replacements from right to left so earlier offsets remain valid.
  const edits = [];
  const clonedDefs = [];
  let newParams = rewriteLocations(entry.paramsStr, map);

  for (const name of sharedStructs) {
    const st = entry.structDecls.get(name);
    const cloneName = `__kw_vin_${name}`;
    const originalBody = wgsl.slice(st.open, st.close + 1);
    const remappedBody = rewriteLocations(originalBody, map);
    clonedDefs.push(`struct ${cloneName} ${remappedBody}\n`);
    newParams = newParams.replace(new RegExp(`(:\\s*)${name}\\b`, "g"), `$1${cloneName}`);
  }

  if (newParams !== entry.paramsStr) {
    edits.push({ start: entry.openParen + 1, end: entry.closeParen, text: newParams });
  }

  for (const name of nonSharedStructs) {
    const st = entry.structDecls.get(name);
    const orig = wgsl.slice(st.open, st.close + 1);
    const next = rewriteLocations(orig, map);
    if (next !== orig) edits.push({ start: st.open, end: st.close + 1, text: next });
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
