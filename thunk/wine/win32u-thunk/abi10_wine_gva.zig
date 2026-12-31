// SPDX-License-Identifier: MIT
// CI-only opt-in ABI 10 Linux MM bridge for Wine 11.0 win32u DIB AlphaBlend
// (KWFEX_FT_OP_WINE_DIB_BLEND_RECTS = 4u).
// Deliberately keeps NO GuestVA or host translation between calls.
const c = @import("state.zig");
const std = @import("std");

const page_size: u64 = 4096;
const page_mask: u64 = page_size - 1;
const max_copy_pages: usize = 256;
const stage_cap: u32 = 262144; // 256 KiB chunked staging inside kernel linear memory
const reply_magic: u64 = 0x57424c44; // "WBLD"

extern fn kwfex_wine_host_dispatch_v1(
    cpu_state: *const c.St,
    op_id: u32,
    req_va: u64,
    mode_flags: u64,
) u64;

var g_stage: [stage_cap]u8 align(16) = @splat(0);
var g_page_info: [2]u64 align(8) = @splat(0);

var gva_status: u32 = 0;
var gva_reads: u64 = 0;
var gva_writes: u64 = 0;
var gva_faults: u64 = 0;
var gva_read_bytes: u64 = 0;
var gva_write_bytes: u64 = 0;
var gva_last_fault_addr: u64 = 0;
var gva_last_fault_access: u32 = 0;

fn bump(value: *u64) void {
    value.* +|= 1;
}

fn failed(s: *const c.St, status: u32, saved_addr: u64, saved_access: u32) u32 {
    gva_status = status;
    bump(&gva_faults);
    gva_last_fault_addr = s.m.priv.fault_addr;
    gva_last_fault_access = s.m.priv.fault_access;
    s.m.priv.fault_addr = saved_addr;
    s.m.priv.fault_access = saved_access;
    return status;
}

fn supported_context(s: *const c.St) bool {
    return !c.smp and s.r.is_compat == 0 and (s.r.cs & 3) == 3;
}

fn preflight(s: *const c.St, va: u64, len: u32, writing: bool) u32 {
    if (gva_status != 0) return gva_status;
    if (!supported_context(s)) {
        gva_status = 5;
        bump(&gva_faults);
        return gva_status;
    }
    if (len == 0) return 0;
    const bytes: u64 = len;
    if (bytes > std.math.maxInt(u64) - va) {
        gva_status = 3;
        bump(&gva_faults);
        return gva_status;
    }

    const saved_addr = s.m.priv.fault_addr;
    const saved_access = s.m.priv.fault_access;
    var cursor = va;
    var remaining = bytes;
    _ = c.checkAccessRange(s.*, va, bytes) catch
        return failed(s, 2, saved_addr, saved_access);

    while (remaining != 0) {
        const page_left = page_size - (cursor & page_mask);
        const step = @min(remaining, page_left);
        _ = c.checkAccessRange(s.*, cursor, step) catch
            return failed(s, 2, saved_addr, saved_access);
        if (writing) {
            s.m.probe(cursor, .write) catch
                return failed(s, 2, saved_addr, saved_access);
        } else {
            s.m.probe(cursor, .read) catch
                return failed(s, 1, saved_addr, saved_access);
        }
        cursor += step;
        remaining -= step;
    }
    return 0;
}

export fn kwfex_wine_stage_ptr_v1() [*]u8 {
    return &g_stage;
}

export fn kwfex_wine_stage_cap_v1() u32 {
    return stage_cap;
}

export fn kwfex_wine_page_info_buf_v1() [*]u64 {
    return &g_page_info;
}

export fn kwfex_wine_gva_reset_v1(_: ?*const anyopaque) u32 {
    gva_status = 0;
    gva_reads = 0;
    gva_writes = 0;
    gva_faults = 0;
    gva_read_bytes = 0;
    gva_write_bytes = 0;
    gva_last_fault_addr = 0;
    gva_last_fault_access = 0;
    return 0;
}

export fn kwfex_wine_gva_copy_from_v1(
    cpu_state: *const c.St,
    guest_va: u64,
    length: u32,
    private_dst: [*]u8,
) u32 {
    if (gva_status != 0) return gva_status;
    if (length == 0) return 0;
    bump(&gva_reads);
    const saved_addr = cpu_state.m.priv.fault_addr;
    const saved_access = cpu_state.m.priv.fault_access;
    const status = preflight(cpu_state, guest_va, length, false);
    if (status != 0) return status;

    var cursor = guest_va;
    var remaining = length;
    var dst_off: u32 = 0;
    while (remaining != 0) {
        const n: u32 = @intCast(@min(@as(u64, remaining), page_size - (cursor & page_mask)));
        const host_addr = cpu_state.m.readHost(cursor) catch {
            return failed(cpu_state, 1, saved_addr, saved_access);
        };
        if (host_addr > std.math.maxInt(usize)) {
            return failed(cpu_state, 5, saved_addr, saved_access);
        }
        const src_ptr: [*]const allowzero u8 = @ptrFromInt(@as(usize, @intCast(host_addr)));
        var j: u32 = 0;
        while (j < n) : (j += 1) {
            private_dst[dst_off + j] = src_ptr[j];
        }
        dst_off += n;
        cursor += n;
        remaining -= n;
    }
    gva_read_bytes +|= length;
    return 0;
}

export fn kwfex_wine_gva_check_write_v1(
    cpu_state: *const c.St,
    guest_va: u64,
    length: u32,
) u32 {
    if (gva_status != 0) return gva_status;
    bump(&gva_writes);
    return preflight(cpu_state, guest_va, length, true);
}

export fn kwfex_wine_gva_copy_to_v1(
    cpu_state: *const c.St,
    guest_va: u64,
    length: u32,
    private_src: [*]const u8,
) u32 {
    if (gva_status != 0) return gva_status;
    if (length == 0) return 0;
    bump(&gva_writes);
    const saved_addr = cpu_state.m.priv.fault_addr;
    const saved_access = cpu_state.m.priv.fault_access;
    if (preflight(cpu_state, guest_va, length, true) != 0) return gva_status;

    const pages_needed: usize = @intCast(((guest_va & page_mask) + length + page_mask) / page_size);
    if (pages_needed > max_copy_pages) {
        gva_status = 5;
        bump(&gva_faults);
        return gva_status;
    }
    var host_page: [max_copy_pages]usize = undefined;
    var page_bytes: [max_copy_pages]u32 = undefined;
    var page_count: usize = 0;
    var cursor = guest_va;
    var remaining = length;

    // Resolve EVERY destination page BEFORE mutating byte 0.
    while (remaining != 0) {
        const n: u32 = @intCast(@min(@as(u64, remaining), page_size - (cursor & page_mask)));
        const host_addr = cpu_state.m.writeHost(cursor, n) catch {
            cpu_state.m.finishSmc();
            return failed(cpu_state, 2, saved_addr, saved_access);
        };
        if (host_addr > std.math.maxInt(usize)) {
            cpu_state.m.finishSmc();
            return failed(cpu_state, 5, saved_addr, saved_access);
        }
        host_page[page_count] = @intCast(host_addr);
        page_bytes[page_count] = n;
        page_count += 1;
        cursor += n;
        remaining -= n;
    }

    var source_offset: u32 = 0;
    for (0..page_count) |p| {
        const dst_ptr: [*]allowzero u8 = @ptrFromInt(host_page[p]);
        var j: u32 = 0;
        while (j < page_bytes[p]) : (j += 1) {
            dst_ptr[j] = private_src[source_offset + j];
        }
        source_offset += page_bytes[p];
    }
    cpu_state.m.finishSmc();
    gva_write_bytes +|= length;
    return 0;
}

// Read-only Linux PTE & physical offset inspection for FastMem eligibility telemetry.
// Does NOT poison gva_status and does NOT mutate any guest memory or code cache.
export fn kwfex_wine_gva_page_info_v1(
    cpu_state: *const c.St,
    guest_va: u64,
    writing: u32,
) u32 {
    g_page_info[0] = 5;
    g_page_info[1] = 0;
    if (!supported_context(cpu_state)) return 5;
    const saved_addr = cpu_state.m.priv.fault_addr;
    const saved_access = cpu_state.m.priv.fault_access;
    const page_va = guest_va & ~page_mask;
    _ = c.checkAccessRange(cpu_state.*, page_va, 1) catch {
        cpu_state.m.priv.fault_addr = saved_addr;
        cpu_state.m.priv.fault_access = saved_access;
        g_page_info[0] = 2;
        return 2;
    };
    if (writing != 0) {
        cpu_state.m.probe(page_va, .write) catch {
            cpu_state.m.priv.fault_addr = saved_addr;
            cpu_state.m.priv.fault_access = saved_access;
            g_page_info[0] = 2;
            return 2;
        };
    } else {
        cpu_state.m.probe(page_va, .read) catch {
            cpu_state.m.priv.fault_addr = saved_addr;
            cpu_state.m.priv.fault_access = saved_access;
            g_page_info[0] = 1;
            return 1;
        };
    }
    const host_addr = cpu_state.m.readHost(page_va) catch {
        cpu_state.m.priv.fault_addr = saved_addr;
        cpu_state.m.priv.fault_access = saved_access;
        g_page_info[0] = 1;
        return 1;
    };
    g_page_info[0] = 0;
    g_page_info[1] = host_addr;
    return 0;
}

export fn kwfex_wine_gva_last_status_v1() u32 {
    return gva_status;
}
export fn kwfex_wine_gva_read_calls_v1() u64 {
    return gva_reads;
}
export fn kwfex_wine_gva_write_calls_v1() u64 {
    return gva_writes;
}
export fn kwfex_wine_gva_fault_calls_v1() u64 {
    return gva_faults;
}
export fn kwfex_wine_gva_read_bytes_v1() u64 {
    return gva_read_bytes;
}
export fn kwfex_wine_gva_write_bytes_v1() u64 {
    return gva_write_bytes;
}

pub fn submit(s: c.St) void {
    const g = &s.r.gpr;
    _ = kwfex_wine_gva_reset_v1(&s);
    const op_id: u32 = @truncate(g[c.RBX]);
    const req_va: u64 = g[c.RDX];
    const mode_flags: u64 = g[c.RSI];
    const packed_res = kwfex_wine_host_dispatch_v1(&s, op_id, req_va, mode_flags);
    g[c.RAX] = packed_res;
    g[c.RBX] = gva_reads;
    g[c.RDX] = gva_writes;
    g[c.RCX] = gva_faults;
    g[8] = gva_read_bytes;
    g[9] = gva_write_bytes;
    g[10] = reply_magic;
}
