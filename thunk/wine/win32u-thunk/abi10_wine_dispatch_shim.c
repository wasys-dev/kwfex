/* SPDX-License-Identifier: MIT
 * Minimal freestanding wasm64 import trampoline matching #96's proven pattern.
 * Keeps Zig source free of version-specific import module syntax.
 */
#include <stdint.h>

__attribute__((import_module("kwfex_wine"), import_name("dispatch")))
extern uint64_t kwfex_wine_js_dispatch(
    const void *cpu_state, uint32_t op_id, uint64_t req_va, uint64_t mode_flags);

uint64_t kwfex_wine_host_dispatch_v1(
    const void *cpu_state, uint32_t op_id, uint64_t req_va, uint64_t mode_flags)
{
    return kwfex_wine_js_dispatch(cpu_state, op_id, req_va, mode_flags);
}
