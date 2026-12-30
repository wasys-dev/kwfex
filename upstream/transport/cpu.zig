// SPDX-License-Identifier: MIT
// Experimental extension for an explicitly selected x86-64 CPU build.
const c = @import("state.zig");

extern fn kwfex_service(ctx: *const c.St, request: *const [32]u8, reply: *[20]u8) u32;

// C consumes one translated page synchronously. Never return a host
// pointer through the CPU register protocol. SMP needs a separate lifetime
// guarantee before sharing this path.
export fn kwfex_resolve_readonly(s: *const c.St, va: u64, len: u32, out: *?[*]const u8) c_int {
    out.* = null;
    if (c.smp or s.r.is_compat != 0) return 1;
    if (len == 0 or len > 4096 - (va & 4095) or va >= (1 << 47)) return 1;
    _ = c.checkAccessRange(s.*, va, len) catch return 1;
    const old_addr = s.m.priv.fault_addr;
    const old_access = s.m.priv.fault_access;
    const ptr = s.m.readPtr(u8, va) catch {
        s.m.priv.fault_addr = old_addr;
        s.m.priv.fault_access = old_access;
        return 1;
    };
    if (@intFromPtr(ptr) == 0) return 1;
    out.* = @ptrFromInt(@intFromPtr(ptr));
    return 0;
}

pub fn submit(s: c.St) void {
    const g = &s.r.gpr;
    const request: [32]u8 = @bitCast([4]u64{ g[c.RBX], g[c.RDX], g[c.RSI], g[c.RDI] });
    var reply: [20]u8 = @splat(0);
    const used = kwfex_service(&s, &request, &reply);
    const words: [5]u32 = @bitCast(reply);
    g[c.RAX] = words[0];
    g[c.RBX] = words[1];
    g[c.RCX] = (words[2] & 0xffff) | ((used & 1) << 16);
    g[c.RDX] = words[4];
}

// Page-local output grants expire before CPUID returns. writeHost covers
// the full range for SMC invalidation, including partial first/last pages.
export fn kwfex_resolve_output(s: *const c.St, va: u64, len: u32, out: *?[*]u8) c_int {
    out.* = null;
    if (c.smp or s.r.is_compat != 0 or len == 0 or len > 4096 - (va & 4095) or va >= (1 << 47)) return 1;
    _ = c.checkAccessRange(s.*, va, len) catch return 1;
    const old_addr = s.m.priv.fault_addr;
    const old_access = s.m.priv.fault_access;
    const host = s.m.writeHost(va, len) catch {
        s.m.priv.fault_addr = old_addr;
        s.m.priv.fault_access = old_access;
        return 1;
    };
    if (host == 0) return 1;
    out.* = @ptrFromInt(@as(usize, @intCast(host)));
    return 0;
}

extern fn kwfex_zstep(ctx: *const c.St, owner: u64, token: u64, cmd: u32, lengths: u64, input: u64, output: u64, reply: *[3]u64) void;

pub fn stream(s: c.St) void {
    const g = &s.r.gpr;
    var reply: [3]u64 = @splat(0);
    kwfex_zstep(&s, s.m.pgd, g[c.RBX], @truncate(g[8]), g[c.RDX], g[c.RSI], g[c.RDI], &reply);
    g[c.RAX] = 0x5a533031;
    g[c.RBX] = reply[0];
    g[c.RCX] = reply[1];
    g[c.RDX] = reply[2];
}
