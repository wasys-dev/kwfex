// SPDX-License-Identifier: MIT
// Temporary UP/ABI10 test hook. This file is copied into RUNNER_TEMP only.
const c = @import("state.zig");
const builtin = @import("builtin");

extern fn kwfex_live_service(ctx: *const c.St, request: *const [32]u8, reply: *[20]u8) u32;

fn call_live_service(ctx: *const c.St, request: *const [32]u8, reply: *[20]u8) u32 {
    if (comptime (builtin.cpu.arch == .wasm32 or builtin.cpu.arch == .wasm64)) {
        return kwfex_live_service(ctx, request, reply);
    }
    return 0;
}

fn restore_fault(s: *const c.St, old_addr: u64, old_access: u32) void {
    s.m.priv.fault_addr = old_addr;
    s.m.priv.fault_access = old_access;
}

// The returned Wasm host pointer is consumed only by the synchronous C call
// made while this x86 task is stopped at CPUID. It is never put in registers.
export fn kwfex_resolve_readonly(s: *const c.St, va: u64, len: u32, out: *?[*]const u8) c_int {
    out.* = null;
    if (c.smp or (s.r.cs & 3) != 3 or s.r.is_compat != 0 or len == 0 or
        len > 4096 - (va & 4095) or va >= (1 << 47)) return 1;

    const old_addr = s.m.priv.fault_addr;
    const old_access = s.m.priv.fault_access;
    var resolved = false;
    defer {
        if (!resolved) restore_fault(s, old_addr, old_access);
    }

    _ = c.checkAccessRange(s.*, va, @as(u64, len)) catch return 1;
    const ptr = s.m.readPtr(u8, va) catch return 1;
    const host = @intFromPtr(ptr);
    if (host == 0) return 1;
    out.* = @ptrFromInt(host);
    resolved = true;
    return 0;
}

export fn kwfex_resolve_writable(s: *const c.St, va: u64, len: u32, out: *?[*]u8) c_int {
    out.* = null;
    if (c.smp or (s.r.cs & 3) != 3 or s.r.is_compat != 0 or len == 0 or
        len > 4096 - (va & 4095) or va >= (1 << 47)) return 1;

    const old_addr = s.m.priv.fault_addr;
    const old_access = s.m.priv.fault_access;
    var resolved = false;
    defer {
        if (!resolved) restore_fault(s, old_addr, old_access);
    }

    _ = c.checkAccessRange(s.*, va, @as(u64, len)) catch return 1;
    const host = s.m.writeHost(va, @as(u64, len)) catch return 1;
    if (host == 0) return 1;
    out.* = @ptrFromInt(@as(usize, @intCast(host)));
    resolved = true;
    return 0;
}

pub fn submit(s: c.St) void {
    const g = &s.r.gpr;
    const request: [32]u8 = @bitCast([4]u64{
        g[c.RBX], g[c.RDX], g[c.RSI], g[c.RDI],
    });
    var reply: [20]u8 = @splat(0);
    const used = call_live_service(&s, &request, &reply);
    const words: [5]u32 = @bitCast(reply);
    g[c.RAX] = words[0];
    g[c.RBX] = words[1];
    g[c.RCX] = (words[2] & 0xffff) | ((used & 1) << 16);
    g[c.RDX] = words[4];
}
