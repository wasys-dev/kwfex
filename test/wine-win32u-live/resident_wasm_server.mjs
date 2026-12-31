// SPDX-License-Identifier: MIT
// Persistent single-instance AF_UNIX server hosting H3 #111's unmodified
// resident Wine 11.0 win32u AlphaBlend Wasm component (Stage 1 Mixed OR Stage 2 FastMem).
// ZERO per-call subprocesses, ZERO per-call WebAssembly.Instance creations!
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(n); return i < 0 ? undefined : args[i + 1]; };
const mode = opt("--mode") || "mixed"; // "mixed" | "fastmem"
const sockPath = resolve(opt("--sock"));
const h3Dir = resolve(opt("--h3-dir"));
const statsOut = resolve(opt("--stats-out"));

const stage1Mod = await import(pathToFileURL(resolve(h3Dir, "wine_win32u_wasm_host.mjs")).href);
const stage2Mod = await import(pathToFileURL(resolve(h3Dir, "wine_win32u_fastmem_host.mjs")).href);
const wasm1 = readFileSync(resolve(h3Dir, "kwfex_wine_win32u_blend.wasm"));
const wasm2 = readFileSync(resolve(h3Dir, "kwfex_wine_win32u_blend_fastmem.wasm"));

const host1 = mode === "mixed" ? await stage1Mod.createWineBlendWasmHost(wasm1) : null;
const guestMemory = mode === "fastmem" ? new WebAssembly.Memory({ initial: 64, maximum: 64 }) : null; // 4 MiB
const host2 = mode === "fastmem"
  ? await stage2Mod.createWineBlendFastMemHost(wasm2, wasm1, { guestMemory, initialEpoch: 1, allowMixedFallback: false })
  : null;

const summary = {
  runtimeScope: "host_x86_64_wine11_resident_wasm_end_to_end",
  mode,
  note: mode === "fastmem"
    ? "Exercises H3 #111 Stage 2 Scoped FastMem Wasm (env.memory, 0 function imports) with checked TLB grants; host AF_UNIX transport still copies pixels into guestMemory (explicitly tracked in hostBridgeCopiedBytes)."
    : "Exercises H3 #111 Stage 1 Mixed MM Wasm (0 imports, 1 resident instance) over persistent AF_UNIX socket.",
  calls: 0,
  hits: 0,
  fallbacks: 0,
  faults: 0,
  variant8888: 0,
  variant32: 0,
  hostBridgeCopiedBytes: 0,
  crossings: 0,
  totalDispatchMs: 0,
  callDetails: [],
};

function decodeSurface(buf, off) {
  const dv = new DataView(buf.buffer, buf.byteOffset + off, 48);
  return {
    bitsVa: dv.getBigUint64(0, true),
    width: dv.getInt32(8, true),
    height: dv.getInt32(12, true),
    stride: dv.getInt32(16, true),
    bitCount: dv.getUint32(20, true),
    compression: dv.getUint32(24, true),
    redMask: dv.getUint32(28, true),
    greenMask: dv.getUint32(32, true),
    blueMask: dv.getUint32(36, true),
    redShift: dv.getUint8(40),
    greenShift: dv.getUint8(41),
    blueShift: dv.getUint8(42),
    redLen: dv.getUint8(43),
    greenLen: dv.getUint8(44),
    blueLen: dv.getUint8(45),
    reserved: dv.getUint16(46, true),
  };
}

function decodeReq(buf) {
  const dv = new DataView(buf.buffer, buf.byteOffset, 136);
  return {
    magic: dv.getUint32(0, true),
    version: dv.getUint32(4, true),
    variant: dv.getUint32(8, true),
    numRects: dv.getUint32(12, true),
    rectsVa: dv.getBigUint64(16, true),
    offsetX: dv.getInt32(24, true),
    offsetY: dv.getInt32(28, true),
    blendOp: dv.getUint8(32),
    blendFlags: dv.getUint8(33),
    sourceConstantAlpha: dv.getUint8(34),
    alphaFormat: dv.getUint8(35),
    flags: dv.getUint32(36, true),
    dst: decodeSurface(buf, 40),
    src: decodeSurface(buf, 88),
  };
}

function writeOut(status, writes) {
  let size = 8;
  for (const w of writes) size += 12 + w.bytes.length;
  const out = Buffer.allocUnsafe(size);
  out.writeUInt32LE(status >>> 0, 0);
  out.writeUInt32LE(writes.length >>> 0, 4);
  let p = 8;
  for (const w of writes) {
    out.writeBigUInt64LE(w.va, p);
    out.writeUInt32LE(w.bytes.length >>> 0, p + 8);
    Buffer.from(w.bytes.buffer, w.bytes.byteOffset, w.bytes.length).copy(out, p + 12);
    p += 12 + w.bytes.length;
  }
  return out;
}

function pageAlignUp(x) {
  return (x + 4095) & ~4095;
}

function handleCall(reqBuf, hdrBuf, vasBuf, rectsBuf, srcBuf, dstBuf) {
  const t0 = performance.now();
  const req = decodeReq(reqBuf);
  const srcMinVa = vasBuf.readBigUInt64LE(0);
  const dstMinVa = vasBuf.readBigUInt64LE(8);
  summary.calls++;
  summary.crossings++;
  summary.hostBridgeCopiedBytes += reqBuf.length + rectsBuf.length + srcBuf.length + dstBuf.length;
  if (req.variant === 1) summary.variant8888++;
  else if (req.variant === 2) summary.variant32++;

  if (mode === "mixed") {
    const writes = [];
    const sliceSpan = (buf, baseVa, va, len) => {
      if (va < baseVa) return null;
      const off = va - baseVa;
      const end = off + BigInt(len);
      if (end > BigInt(buf.length)) return null;
      const copy = new Uint8Array(len);
      copy.set(buf.subarray(Number(off), Number(end)));
      return copy;
    };
    const mm = {
      readSpan(va, len) {
        const rr = sliceSpan(rectsBuf, req.rectsVa, va, len);
        if (rr) return { status: 0, bytes: rr };
        const sr = sliceSpan(srcBuf, srcMinVa, va, len);
        if (sr) return { status: 0, bytes: sr };
        const dr = sliceSpan(dstBuf, dstMinVa, va, len);
        if (dr) return { status: 0, bytes: dr };
        return { status: -1, bytes: new Uint8Array(0) };
      },
      writeSpan(va, bytes) {
        const copy = new Uint8Array(bytes.length);
        copy.set(bytes);
        writes.push({ va, bytes: copy });
        summary.hostBridgeCopiedBytes += bytes.length;
        return 0;
      },
    };
    const st = host1.dispatch(req, mm);
    const ms = Number((performance.now() - t0).toFixed(4));
    summary.totalDispatchMs = Number((summary.totalDispatchMs + ms).toFixed(4));
    if (st === 0) summary.hits++;
    else if (st === 1) summary.fallbacks++;
    else summary.faults++;
    summary.callDetails.push({ variant: req.variant, status: st, dstVa: "0x" + req.dst.bitsVa.toString(16), dstStride: req.dst.stride, srcVa: "0x" + req.src.bitsVa.toString(16), srcStride: req.src.stride, ms });
    return writeOut(st, st === 0 ? writes : []);
  }

  // Stage 2 Scoped FastMem: place validated pixel spans cleanly inside guestMemory after privateEnd.
  const u8 = new Uint8Array(guestMemory.buffer);
  const privateEnd = host2.getStats().privateEnd;
  const srcOff = pageAlignUp(privateEnd);
  const dstOff = pageAlignUp(srcOff + srcBuf.length);
  u8.set(srcBuf, srcOff);
  u8.set(dstBuf, dstOff);
  host2.setTlbEntries([
    { gvaBase: srcMinVa, memOff: srcOff, len: srcBuf.length, perms: stage2Mod.KWFEX_WINE_FM_PERM_READ },
    { gvaBase: dstMinVa, memOff: dstOff, len: dstBuf.length, perms: stage2Mod.KWFEX_WINE_FM_PERM_READ | stage2Mod.KWFEX_WINE_FM_PERM_WRITE },
  ], 1);

  const res = host2.dispatch({ ...req, flags: 1 }, null, {
    allowMixedFallback: false,
    rectsBytes: new Uint8Array(rectsBuf),
  });
  const ms = Number((performance.now() - t0).toFixed(4));
  summary.totalDispatchMs = Number((summary.totalDispatchMs + ms).toFixed(4));
  const writes = [];
  if (res.status === 0) {
    summary.hits++;
    // Return exact touched clipped rectangle rows (same guard preservation guarantee as Stage 1!).
    const rdv = new DataView(rectsBuf.buffer, rectsBuf.byteOffset, rectsBuf.length);
    const dstStride = BigInt(req.dst.stride);
    for (let i = 0; i < req.numRects; i++) {
      const l = rdv.getInt32(i * 16 + 0, true);
      const t = rdv.getInt32(i * 16 + 4, true);
      const r = rdv.getInt32(i * 16 + 8, true);
      const b = rdv.getInt32(i * 16 + 12, true);
      const spanLen = (r - l) * 4;
      for (let y = t; y < b; y++) {
        const rowVa = req.dst.bitsVa + BigInt(y) * dstStride + BigInt(l * 4);
        const rowOff = Number(rowVa - dstMinVa);
        const copy = new Uint8Array(spanLen);
        copy.set(new Uint8Array(guestMemory.buffer, dstOff + rowOff, spanLen));
        writes.push({ va: rowVa, bytes: copy });
        summary.hostBridgeCopiedBytes += spanLen;
      }
    }
  } else if (res.status === 1) {
    summary.fallbacks++;
  } else {
    summary.faults++;
  }
  summary.callDetails.push({ variant: req.variant, status: res.status, mode: res.mode, reason: res.reason, dstVa: "0x" + req.dst.bitsVa.toString(16), dstStride: req.dst.stride, srcVa: "0x" + req.src.bitsVa.toString(16), srcStride: req.src.stride, ms });
  return writeOut(res.status, writes);
}

try { rmSync(sockPath, { force: true }); } catch {}
const server = net.createServer((sock) => {
  let acc = Buffer.alloc(0);
  sock.on("data", (chunk) => {
    acc = Buffer.concat([acc, chunk]);
    while (acc.length >= 136 + 12 + 16) {
      const srcLen = acc.readUInt32LE(136);
      const dstLen = acc.readUInt32LE(140);
      const rectBytes = acc.readUInt32LE(144);
      const total = 136 + 12 + 16 + rectBytes + srcLen + dstLen;
      if (acc.length < total) break;
      const reqBuf = acc.subarray(0, 136);
      const hdrBuf = acc.subarray(136, 148);
      const vasBuf = acc.subarray(148, 164);
      const rectsBuf = acc.subarray(164, 164 + rectBytes);
      const srcBuf = acc.subarray(164 + rectBytes, 164 + rectBytes + srcLen);
      const dstBuf = acc.subarray(164 + rectBytes + srcLen, total);
      acc = acc.subarray(total);
      const resp = handleCall(reqBuf, hdrBuf, vasBuf, rectsBuf, srcBuf, dstBuf);
      sock.write(resp);
    }
  });
});

function shutdown() {
  mkdirSync(dirname(statsOut), { recursive: true });
  summary.hostStats = mode === "mixed" ? host1.getStats() : host2.getStats();
  writeFileSync(statsOut, JSON.stringify(summary, null, 2) + "\n");
  if (host1) host1.destroy();
  if (host2) host2.destroy();
  server.closeAllConnections?.();
  server.close(() => {
    try { rmSync(sockPath, { force: true }); } catch {}
    process.exit(0);
  });
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
server.listen(sockPath, () => {
  console.log(`Z2_RESIDENT_WASM_SERVER_READY mode=${mode} sock=${sockPath}`);
});
