// SPDX-License-Identifier: MIT
// Experimental extension for an explicitly selected x86-64 CPU build.
const c = @import("state.zig");

extern fn kwfex_service(ctx: *const c.St, request: *const [32]u8, reply: *[20]u8) u32;

// The sole pointer exposed to C is our synchronous stack context, never a guest
// address or a durable translation. A miss must not leak a pending CPU fault
// into the next instruction. The wrapper can retry with ordinary guest loads.
export fn kwfex_read_span(s: *const c.St, va: u64, len: u32, dest: [*]u8) c_int {
    if (len == 0 or len > 4096 - (va & 4095) or va >= (1 << 47)) return 1;
    _ = c.checkAccessRange(s.*, va, len) catch return 1;
    const old_addr = s.m.priv.fault_addr;
    const old_access = s.m.priv.fault_access;
    const ptr = s.m.readPtr(u8, va) catch {
        s.m.priv.fault_addr = old_addr;
        s.m.priv.fault_access = old_access;
        return 1;
    };
    const bytes: [*]allowzero const u8 = @ptrCast(ptr);
    @memcpy(dest[0..len], bytes[0..len]);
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
