// SPDX-License-Identifier: MIT
/*
 * Pure-MIT zero-dependency ESM host wrapper for the unified 6/6 Wine 11.0
 * `dib_driver` zero-copy multi-memory `mem1` component
 * (`wine-dibdrv-component-mem1.wasm`).
 *
 * Binds ONE resident component instance directly to guest RAM (`mem0`) and
 * routes entire KDF2 batches (`PatBlt`, `Rectangle`, `LineTo`, `Polyline`,
 * `Ellipse`, `RoundRect`, `ExtFloodFill`, `StretchBlt`, `AlphaBlend`, `BitBlt`,
 * multi-rect `RGNDATA`, solid/hatch/pattern brushes) with zero pixel staging
 * (`copy_b2p=0`, `copy_p2b=0`, `env=0`, `wasi=0`, `kwfex_lmm=0`).
 *
 * Honest scope: `kwfex_win32u_trap.*` imports remain strictly fail-closed.
 */

export const KDF2_MAGIC = 0x4b444632; // "KDF2" LE
export const KDF2_VERSION = 1;
export const KDF2_MAX_BATCH_CMDS = 256;
export const KDF2_MAX_CLIP_RECTS = 64;
export const KDF2_MAX_POLY_PTS = 64;

export const KDF2_OP = Object.freeze({
  PATBLT: 1,
  ALPHABLEND: 2,
  STRETCHBLT: 3,
  BITBLT: 4,
  RECTANGLE: 5,
  LINETO: 6,
  POLYLINE: 7,
  ELLIPSE: 8,
  ROUNDRECT: 9,
  EXTFLOODFILL: 10,
  SET_CLIP_RGN: 11,
  SELECT_BRUSH: 12,
  POLYGON: 13,
  ARC: 14,
  CHORD: 15,
  POLYPOLYLINE: 16,
  PIE: 17,
  GRADIENT_FILL: 18,
  GLYPH_ALPHA8: 19,
  GLYPH_LCD: 20,
  NON32_BATCH: 21,
});

export const KDF2_FLAG = Object.freeze({
  SELF_COPY: 1,
  SOURCE_OFFSET: 2,
  SOURCE_GEOMETRY: 4,
  HAS_EXT_SRC_RC: 8,
});

export const KDF2_BRUSH_STYLE = Object.freeze({
  SOLID: 0,
  NULL: 1,
  HATCHED: 2,
  PATTERN: 3,
});

export function encodeKdf2Header({
  cmdCount,
  dstVa,
  srcVa = 0n,
  dstW,
  dstH,
  dstStride,
  srcW = 0,
  srcH = 0,
  srcStride = 0,
  rectScratchVa = 0n,
  flags = 0,
}) {
  if (!Number.isInteger(cmdCount) || cmdCount < 1 || cmdCount > KDF2_MAX_BATCH_CMDS) {
    throw new RangeError(`KDF2 cmdCount out of range: ${cmdCount}`);
  }
  const buf = new Uint8Array(64);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, KDF2_MAGIC, true);
  dv.setUint32(4, KDF2_VERSION, true);
  dv.setUint32(8, cmdCount >>> 0, true);
  dv.setUint32(12, flags >>> 0, true);
  dv.setBigUint64(16, BigInt(dstVa), true);
  dv.setBigUint64(24, BigInt(srcVa), true);
  dv.setInt32(32, dstW | 0, true);
  dv.setInt32(36, dstH | 0, true);
  dv.setInt32(40, dstStride | 0, true);
  dv.setInt32(44, (srcW || dstW) | 0, true);
  dv.setInt32(48, (srcH || dstH) | 0, true);
  dv.setInt32(52, (srcStride || dstStride) | 0, true);
  dv.setBigUint64(56, BigInt(rectScratchVa), true);
  return buf;
}

export function encodeKdf2Command(cmd) {
  const buf = new Uint8Array(128);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, cmd.op >>> 0, true);
  dv.setUint32(4, (cmd.flags ?? 0) >>> 0, true);
  dv.setBigUint64(8, BigInt(cmd.dstVa ?? 0n), true);
  dv.setBigUint64(16, BigInt(cmd.srcVa ?? 0n), true);
  dv.setInt32(24, (cmd.l ?? 0) | 0, true);
  dv.setInt32(28, (cmd.t ?? 0) | 0, true);
  dv.setInt32(32, (cmd.r ?? 0) | 0, true);
  dv.setInt32(36, (cmd.b ?? 0) | 0, true);
  dv.setInt32(40, (cmd.sx ?? 0) | 0, true);
  dv.setInt32(44, (cmd.sy ?? 0) | 0, true);
  dv.setInt32(48, (cmd.sw ?? 0) | 0, true);
  dv.setInt32(52, (cmd.sh ?? 0) | 0, true);
  dv.setUint32(56, (cmd.rop ?? 0) >>> 0, true);
  dv.setUint32(60, (cmd.penColorref ?? 0) >>> 0, true);
  dv.setUint32(64, (cmd.brushColorref ?? 0) >>> 0, true);
  dv.setUint32(68, (cmd.brushStyle ?? 0) >>> 0, true);
  dv.setUint32(72, (cmd.brushHatch ?? 0) >>> 0, true);
  dv.setUint32(76, (cmd.aux0 ?? 0) >>> 0, true);
  dv.setUint32(80, (cmd.aux1 ?? 0) >>> 0, true);
  dv.setUint8(84, (cmd.constAlpha ?? 0) & 0xff);
  dv.setUint8(85, (cmd.alphaFmt ?? 0) & 0xff);
  dv.setUint16(86, (cmd.penWidth ?? 0) & 0xffff, true);
  dv.setBigUint64(88, BigInt(cmd.auxVa ?? 0n), true);
  dv.setUint32(96, (cmd.auxBytes ?? 0) >>> 0, true);
  dv.setInt32(100, (cmd.dstW ?? 0) | 0, true);
  dv.setInt32(104, (cmd.dstH ?? 0) | 0, true);
  dv.setInt32(108, (cmd.dstStride ?? 0) | 0, true);
  dv.setInt32(112, (cmd.srcW ?? 0) | 0, true);
  dv.setInt32(116, (cmd.srcH ?? 0) | 0, true);
  dv.setInt32(120, (cmd.srcStride ?? 0) | 0, true);
  dv.setUint32(124, 0, true);
  return buf;
}

export function createDibdrvComponentHost({ wasmModule, guestMemory, makeRawImports, onUnexpectedTrap }) {
  const imps = WebAssembly.Module.imports(wasmModule);
  for (const imp of imps) {
    if (imp.module === "env" || imp.module.startsWith("wasi_") || imp.module === "kwfex_lmm") {
      throw new Error(`FORBIDDEN_COMPONENT_IMPORT:${imp.module}.${imp.name}`);
    }
  }
  const trapNames = imps.filter((i) => i.module === "kwfex_win32u_trap").map((i) => i.name);
  let trapHits = 0;
  let exportsObj = null;
  const trapImports = {};
  for (const name of trapNames) {
    trapImports[name] = () => {
      trapHits++;
      if (onUnexpectedTrap) onUnexpectedTrap(name);
      throw new Error(`UNEXPECTED_WIN32U_TRAP:${name}`);
    };
  }
  const instance = new WebAssembly.Instance(wasmModule, {
    kwfex_guest_mem: { memory: guestMemory },
    kwfex_guestva_raw: makeRawImports(() => exportsObj.memory),
    kwfex_win32u_trap: trapImports,
  });
  exportsObj = instance.exports;
  const hdrPtr = Number(exportsObj.kwfex_comp_kdf2_hdr_ptr());
  const cmdsPtr = Number(exportsObj.kwfex_comp_kdf2_cmds_ptr());
  const resPtr = Number(exportsObj.kwfex_comp_kdf2_result_ptr());

  return {
    exports: exportsObj,
    trapNames,
    getTrapHits: () => trapHits,
    dispatchBatch(header, commands) {
      exportsObj.kwfex_comp_reset_state();
      const hdr = encodeKdf2Header({ ...header, cmdCount: commands.length });
      const m1 = new Uint8Array(exportsObj.memory.buffer);
      m1.set(hdr, hdrPtr);
      for (let i = 0; i < commands.length; i++) {
        m1.set(encodeKdf2Command(commands[i]), cmdsPtr + i * 128);
      }
      const status = exportsObj.kwfex_comp_kdf2_dispatch() | 0;
      const dv = new DataView(exportsObj.memory.buffer, resPtr, 32);
      return {
        status,
        cmdsCompleted: dv.getUint32(4, true),
        inModuleKpf1Calls: dv.getUint32(8, true),
        mem0PixelOps: dv.getUint32(12, true),
        trapHits,
        faultCmdIndex: dv.getUint32(20, true),
      };
    },
  };
}
