// SPDX-License-Identifier: MIT
// CI-only opt-in ABI 10 Linux MM bridge for Wine 11.0 win32u DIB AlphaBlend
// (KWFEX_FT_OP_WINE_DIB_BLEND_RECTS = 4u).
//
// THUNK-FAULT-RESTART-1231:
//   - Deliberately keeps NO GuestVA or host translation between calls.
//   - Captures the FIRST genuine required access failure (error.PageFault ONLY
//     — NEVER from checkAccessRange, invalid range, overflow, noncanonical VA,
//     staging limit, or optional page_info probe!) into a call-local record.
//   - On genuine error.PageFault confirmed by host unwind (bit 63 of return):
//     discards transient state, preserves ALL guest CPUID request GPRs,
//     restores saved fault_addr/fault_access, and returns error.PageFault
//     so decode.zig does NOT advance RIP and Linux x86_do_user_fault /
//     handle_mm_fault resolves COW / demand paging (or delivers real SIGSEGV)
//     and restarts the exact same CPUID instruction transparently!
const c = @import("state.zig");
const std = @import("std");

const page_size: u64 = 4096;
const page_mask: u64 = page_size - 1;
const max_copy_pages: usize = 256;
const stage_cap: u32 = 262144; // 256 KiB chunked staging inside kernel linear memory
const reply_magic: u64 = 0x57424c44; // "WBLD"
const want_pf_bit: u64 = @as(u64, 1) << 63;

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

// Call-local genuine error.PageFault record (reset at entry to every submit()).
var gva_pf_pending: bool = false;
var gva_pf_addr: u64 = 0;
var gva_pf_access: u32 = 0;
var gva_cur_rip: u64 = 0;
var gva_cur_pgd: u64 = 0;

fn bump(value: *u64) void {
    value.* +|= 1;
}

// Non-page-fault error (invalid range, noncanonical, overflow, unsupported ctx).
// MUST NOT synthesize error.PageFault!
fn failedNonPf(s: *const c.St, status: u32, saved_addr: u64, saved_access: u32) u32 {
    if (gva_status == 0) gva_status = status;
    bump(&gva_faults);
    s.m.priv.fault_addr = saved_addr;
    s.m.priv.fault_access = saved_access;
    return gva_status;
}

// Genuine required access error.PageFault from s.m.probe / readHost / writeHost.
// Preserves the FIRST genuine failure until submit() unwinds.
fn failedPageFault(s: *const c.St, status: u32, saved_addr: u64, saved_access: u32) u32 {
    if (!gva_pf_pending) {
        gva_pf_pending = true;
        gva_pf_addr = s.m.priv.fault_addr;
        gva_pf_access = s.m.priv.fault_access;
    }
    if (gva_status == 0) gva_status = status;
    bump(&gva_faults);
    s.m.priv.fault_addr = saved_addr;
    s.m.priv.fault_access = saved_access;
    return gva_status;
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
        // Overflow: NEVER synthesize a page fault!
        gva_status = 3;
        bump(&gva_faults);
        return gva_status;
    }

    const saved_addr = s.m.priv.fault_addr;
    const saved_access = s.m.priv.fault_access;
    var cursor = va;
    var remaining = bytes;
    // Noncanonical / invalid user range: NOT a Linux page fault!
    _ = c.checkAccessRange(s.*, va, bytes) catch
        return failedNonPf(s, 6, saved_addr, saved_access);

    while (remaining != 0) {
        const page_left = page_size - (cursor & page_mask);
        const step = @min(remaining, page_left);
        _ = c.checkAccessRange(s.*, cursor, step) catch
            return failedNonPf(s, 6, saved_addr, saved_access);
        if (writing) {
            s.m.probe(cursor, .write) catch |err| {
                if (err == error.PageFault)
                    return failedPageFault(s, 2, saved_addr, saved_access);
                return failedNonPf(s, 6, saved_addr, saved_access);
            };
        } else {
            s.m.probe(cursor, .read) catch |err| {
                if (err == error.PageFault)
                    return failedPageFault(s, 1, saved_addr, saved_access);
                return failedNonPf(s, 6, saved_addr, saved_access);
            };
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
    gva_pf_pending = false;
    gva_pf_addr = 0;
    gva_pf_access = 0;
    return 0;
}

export fn kwfex_wine_gva_check_read_v1(
    cpu_state: *const c.St,
    guest_va: u64,
    length: u32,
) u32 {
    if (gva_status != 0) return gva_status;
    bump(&gva_reads);
    return preflight(cpu_state, guest_va, length, false);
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
        const host_addr = cpu_state.m.readHost(cursor) catch |err| {
            if (err == error.PageFault)
                return failedPageFault(cpu_state, 1, saved_addr, saved_access);
            return failedNonPf(cpu_state, 6, saved_addr, saved_access);
        };
        if (host_addr > std.math.maxInt(usize)) {
            return failedNonPf(cpu_state, 5, saved_addr, saved_access);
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
        const host_addr = cpu_state.m.writeHost(cursor, n) catch |err| {
            cpu_state.m.finishSmc();
            if (err == error.PageFault)
                return failedPageFault(cpu_state, 2, saved_addr, saved_access);
            return failedNonPf(cpu_state, 6, saved_addr, saved_access);
        };
        if (host_addr > std.math.maxInt(usize)) {
            cpu_state.m.finishSmc();
            return failedNonPf(cpu_state, 5, saved_addr, saved_access);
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

// Optional read-only Linux PTE & physical offset inspection for FastMem eligibility telemetry.
// NEVER sets gva_pf_pending, NEVER poisons gva_status, NEVER mutates guest memory.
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
        g_page_info[0] = 6;
        return 6;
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
export fn kwfex_wine_gva_pf_pending_v1() u32 {
    return if (gva_pf_pending) 1 else 0;
}
export fn kwfex_wine_gva_pf_addr_v1() u64 {
    return gva_pf_addr;
}
export fn kwfex_wine_gva_pf_access_v1() u32 {
    return gva_pf_access;
}
export fn kwfex_wine_gva_cur_rip_v1() u64 {
    return gva_cur_rip;
}
export fn kwfex_wine_gva_cur_pgd_v1() u64 {
    return gva_cur_pgd;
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

pub fn submit(s: c.St) c.Error!c.Exit {
    const g = &s.r.gpr;
    _ = kwfex_wine_gva_reset_v1(&s);
    gva_cur_rip = s.r.rip;
    gva_cur_pgd = s.m.pgd;
    const op_id: u32 = @truncate(g[c.RBX]);
    const req_va: u64 = g[c.RDX];
    const mode_flags: u64 = g[c.RSI];
    const packed_res = kwfex_wine_host_dispatch_v1(&s, op_id, req_va, mode_flags);
    const wants_pf = (packed_res & want_pf_bit) != 0;

    if (gva_pf_pending and wants_pf) {
        // Restore the exact FIRST genuine required access fault record,
        // preserve ALL guest CPUID request GPRs, and do NOT advance RIP!
        s.m.priv.fault_addr = gva_pf_addr;
        s.m.priv.fault_access = gva_pf_access;
        gva_pf_pending = false;
        return error.PageFault;
    }

    g[c.RAX] = packed_res & ~want_pf_bit;
    g[c.RBX] = gva_reads;
    g[c.RDX] = gva_writes;
    g[c.RCX] = gva_faults;
    g[8] = gva_read_bytes;
    g[9] = gva_write_bytes;
    g[10] = reply_magic;
    return .next;
}
