// SPDX-License-Identifier: MIT
// CI-only overlay module copied into the pinned ABI 10 checkout in RUNNER_TEMP.
// It deliberately keeps no GuestVA or host translation between calls.
const c = @import("state.zig");
const std = @import("std");

const page_size: u64 = 4096;
const page_mask: u64 = page_size - 1;
const max_copy_pages: usize = 256;

extern fn kwfex_ft_dispatch_v1(
    cpu_state: *const c.St,
    request: *const [4]u64,
    reply: *[8]u64,
) void;
extern fn kwfex_ft_external_stage_v1() [*]u8;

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

export fn kwfex_gva_reset_v1(_: ?*const anyopaque) u32 {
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

export fn kwfex_gva_copy_from_v1(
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

    // Complete validation precedes the first private copy. Each temporary
    // translation is consumed before this function returns.
    var i: u32 = 0;
    while (i < length) : (i += 1) {
        const ptr = cpu_state.m.readPtr(u8, guest_va + @as(u64, i)) catch {
            return failed(cpu_state, 1, saved_addr, saved_access);
        };
        private_dst[i] = ptr.*;
    }
    gva_read_bytes +|= length;
    return 0;
}

export fn kwfex_gva_check_write_v1(
    cpu_state: *const c.St,
    guest_va: u64,
    length: u32,
) u32 {
    if (gva_status != 0) return gva_status;
    bump(&gva_writes);
    return preflight(cpu_state, guest_va, length, true);
}

export fn kwfex_gva_copy_to_v1(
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

    // Resolve every destination before byte zero changes. This is call-local
    // storage only and the UP guest cannot switch mappings during the call.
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
		for (0..page_bytes[p]) |j| {
			const destination: *allowzero align(1) u8 = @ptrFromInt(host_page[p] + j);
            destination.* = private_src[source_offset + @as(u32, @intCast(j))];
        }
        source_offset += page_bytes[p];
    }
    cpu_state.m.finishSmc();
    gva_write_bytes +|= length;
    return 0;
}

fn load_value(cpu_state: *const c.St, guest_va: u64, width: u32) u64 {
    if (gva_status != 0) return 0;
    bump(&gva_reads);
    const saved_addr = cpu_state.m.priv.fault_addr;
    const saved_access = cpu_state.m.priv.fault_access;
    if (preflight(cpu_state, guest_va, width, false) != 0) return 0;
    var value: u64 = 0;
    for (0..width) |i| {
        const ptr = cpu_state.m.readPtr(u8, guest_va + @as(u64, @intCast(i))) catch {
            _ = failed(cpu_state, 1, saved_addr, saved_access);
            return 0;
        };
        value |= @as(u64, ptr.*) << @as(u6, @intCast(i * 8));
    }
    gva_read_bytes +|= width;
    return value;
}

fn store_value(cpu_state: *const c.St, guest_va: u64, value: u64, width: u32) u32 {
    if (gva_status != 0) return gva_status;
    bump(&gva_writes);
    const saved_addr = cpu_state.m.priv.fault_addr;
    const saved_access = cpu_state.m.priv.fault_access;
    if (preflight(cpu_state, guest_va, width, true) != 0) return gva_status;
	var hosts: [2]usize = undefined;
    var lengths: [2]u32 = undefined;
    var n_pages: usize = 0;
    var cursor = guest_va;
    var remaining = width;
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
		hosts[n_pages] = @intCast(host_addr);
        lengths[n_pages] = n;
        n_pages += 1;
        cursor += n;
        remaining -= n;
    }
    var byte_index: u32 = 0;
    for (0..n_pages) |p| {
        for (0..lengths[p]) |j| {
			const destination: *allowzero align(1) u8 = @ptrFromInt(hosts[p] + j);
            destination.* = @truncate(value >> @as(u6, @intCast(byte_index * 8)));
            byte_index += 1;
        }
    }
    cpu_state.m.finishSmc();
    gva_write_bytes +|= width;
    return 0;
}

export fn kwfex_gva_load_u8_v1(cpu_state: *const c.St, guest_va: u64) u32 {
    return @truncate(load_value(cpu_state, guest_va, 1));
}
export fn kwfex_gva_load_u16_v1(cpu_state: *const c.St, guest_va: u64) u32 {
    return @truncate(load_value(cpu_state, guest_va, 2));
}
export fn kwfex_gva_load_u32_v1(cpu_state: *const c.St, guest_va: u64) u32 {
    return @truncate(load_value(cpu_state, guest_va, 4));
}
export fn kwfex_gva_load_u64_v1(cpu_state: *const c.St, guest_va: u64) u64 {
    return load_value(cpu_state, guest_va, 8);
}
export fn kwfex_gva_store_u8_v1(cpu_state: *const c.St, guest_va: u64, value: u32) u32 {
    return store_value(cpu_state, guest_va, value, 1);
}
export fn kwfex_gva_store_u16_v1(cpu_state: *const c.St, guest_va: u64, value: u32) u32 {
    return store_value(cpu_state, guest_va, value, 2);
}
export fn kwfex_gva_store_u32_v1(cpu_state: *const c.St, guest_va: u64, value: u32) u32 {
    return store_value(cpu_state, guest_va, value, 4);
}
export fn kwfex_gva_store_u64_v1(cpu_state: *const c.St, guest_va: u64, value: u64) u32 {
    return store_value(cpu_state, guest_va, value, 8);
}
export fn kwfex_gva_last_status_v1() u32 {
    return gva_status;
}
export fn kwfex_gva_read_calls_v1() u64 {
    return gva_reads;
}
export fn kwfex_gva_write_calls_v1() u64 {
    return gva_writes;
}
export fn kwfex_gva_fault_calls_v1() u64 {
    return gva_faults;
}
export fn kwfex_gva_read_bytes_v1() u64 {
    return gva_read_bytes;
}
export fn kwfex_gva_write_bytes_v1() u64 {
    return gva_write_bytes;
}
export fn kwfex_gva_last_fault_addr_v1() u64 {
    return gva_last_fault_addr;
}
export fn kwfex_gva_last_fault_access_v1() u32 {
    return gva_last_fault_access;
}
export fn kwfex_gva_external_stage_v1() [*]u8 {
    return kwfex_ft_external_stage_v1();
}

pub fn submit(s: c.St) void {
    const g = &s.r.gpr;
    const request: [4]u64 = .{ g[c.RBX], g[c.RDX], g[c.RSI], g[c.RDI] };
    var reply: [8]u64 = @splat(0);
    kwfex_ft_dispatch_v1(&s, &request, &reply);
    g[c.RAX] = reply[0];
    g[c.RBX] = reply[1];
    g[c.RCX] = reply[3];
    g[c.RDX] = reply[2];
    g[8] = reply[4];
    g[9] = reply[5];
    g[10] = reply[6];
    g[11] = reply[7];
}
