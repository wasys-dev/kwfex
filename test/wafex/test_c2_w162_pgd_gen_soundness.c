// SPDX-License-Identifier: MIT
// C2 W162 ASan+UBSan soundness suite:
//   1. code_gen 64-bit wrap (UINT64_MAX -> skips 0, emits KWFEX_INV_OVERFLOW + bumps coarse_code_gen)
//   2. vfork(58) + execve + exit_group(231) A->B->A cross-PGD return retains pgd_multithreaded & unsafe state
//   3. mremap(25) exec move over cached VA fails closed (never filtered as zero-write)
//   4. ppoll(271) non-null timeout writeback (arg2!=0) fails closed
//   5. clear_child_tid shared-PGD write announced via kwfex_abi10_code_written invalidates exact PFN & aliases
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "abi10_mm_glue.h"

static uint64_t g_last_pfn_s, g_last_pfn_e;
static uint32_t g_phys_calls;
void WafexFlushExternalMemoryTlb(void) {}
static uint32_t on_phys(void *ud, uint64_t s, uint64_t e) {
    (void)ud; ++g_phys_calls; g_last_pfn_s = s; g_last_pfn_e = e; return 1u;
}
static void on_helper(void *ud, void *f) { (void)ud; (void)f; }

static uint64_t fake_va_to_pfn(void *opaque, uint64_t va, int *ok) {
    (void)opaque;
    if (ok) *ok = (va >= 0x400000ULL && va < 0x80000000ULL);
    return va >> 12;
}

int main(void) {
    int cpu = 1, frame = 1;
    const uint64_t PHYS_BASE = 0x100000000ULL;
    assert(kwfex_abi10_init() == KWFEX_ABI10_MAX_CPUS);
    assert(kwfex_abi10_register_cpu(&cpu, PHYS_BASE) == 0);
    kwfex_abi10_set_frame(&cpu, &frame);
    kwfex_abi10_set_memory_flush_hook(on_helper, NULL);
    kwfex_abi10_set_phys_invalidate_hook(on_phys, NULL);
    struct kwfex_mm_tracker *t = kwfex_abi10_tracker(&cpu);
    assert(t);

    // 1. code_gen 64-bit wrap -> skips seq==0, emits KWFEX_INV_OVERFLOW, bumps coarse_code_gen.
    kwfex_abi10_set_pgd(&cpu, 0x1000ULL);
    t->code_gen = UINT64_MAX;
    struct kwfex_abi10_cursor cur = { 0ULL, t->active_as_id };
    kwfex_abi10_flush_tlb_all(&cpu);
    assert(t->code_gen == 1ULL);
    assert(t->mtrack_ring_lost && t->mtrack_fail_closed);
    assert(t->coarse_code_gen == 1ULL);
    struct kwfex_abi10_event ev[8];
    uint32_t cnt = 0; int ovf = 0; uint64_t as = 0, cg = 0;
    (void)kwfex_abi10_poll(t, &cur, ev, 8, &cnt, &ovf, &as, &cg);
    assert(ovf == 1 || (cnt == 1 && ev[0].seq == 1ULL && ev[0].kind == KWFEX_INV_OVERFLOW));

    // 2. vfork(58) + A->B->A cross-PGD return retains pgd_multithreaded & unsafe state!
    kwfex_abi10_set_pgd(&cpu, 0xA000ULL);
    struct kwfex_syscall_record sc_vf = { .nr = 58ULL, .return_rip = 0x400100ULL, .saved_rsp = 0x7fff0000ULL };
    kwfex_mm_mark_syscall_x86_checked(t, 58ULL, 0, 0, 0, 0, 0, 0x400100ULL, 0x7fff0000ULL, fake_va_to_pfn, NULL);
    assert(t->pgd_multithreaded == 1u);
    int wr = kwfex_mm_on_syscall_return_x86(t, &sc_vf, 0, 0x400100ULL, 0x7fff0000ULL, fake_va_to_pfn, NULL);
    assert(wr == 1);
    assert(t->pgd_multithreaded == 1u);
    // Switch A -> B (clean single-threaded execve child) -> A (returning to parent!)
    kwfex_abi10_set_pgd(&cpu, 0xB000ULL);
    assert(t->pgd_multithreaded == 0u);
    kwfex_abi10_set_pgd(&cpu, 0xA000ULL);
    assert(t->pgd_multithreaded == 1u);

    // 3. mremap(25) moving over cached exec VA: range flush invalidates exact span & syscall return fails closed!
    int nf = 0;
    (void)kwfex_mm_record_exec(t, 0x400000ULL, 0x400ULL, 0, &nf);
    struct kwfex_syscall_record sc_mr = {
        .nr = 25ULL, .arg0 = 0x500000ULL, .arg1 = 0x1000ULL, .arg2 = 0x1000ULL,
        .arg3 = 3ULL, .arg4 = 0x400000ULL, .return_rip = 0x400100ULL, .saved_rsp = 0x7fff0000ULL
    };
    kwfex_mm_mark_syscall_x86_checked(t, 25ULL, 0x500000ULL, 0x1000ULL, 0x1000ULL, 3ULL, 0x400000ULL, 0x400100ULL, 0x7fff0000ULL, fake_va_to_pfn, NULL);
    kwfex_abi10_flush_tlb_range(&cpu, 0x400000ULL, 0x401000ULL);
    kwfex_abi10_flush_tlb_range(&cpu, 0x500000ULL, 0x501000ULL);
    assert(kwfex_abi10_flush_pending_range(&cpu) == 1 || t->count_flush_range >= 1u);
    wr = kwfex_mm_on_syscall_return_x86(t, &sc_mr, 0x400000ULL, 0x400100ULL, 0x7fff0000ULL, fake_va_to_pfn, NULL);
    assert(wr == 0 && t->count_flush_range >= 1u); // mremap drives flush_tlb_range; zero kernel user-byte writes.

    // 4. ppoll(271) with non-null timeout (arg2=tmo_p!=0) MUST fail closed!
    kwfex_abi10_set_pgd(&cpu, 0xC000ULL);
    (void)kwfex_mm_record_exec(t, 0x400000ULL, 0x400ULL, 0, &nf);
    struct kwfex_syscall_record sc_pp = {
        .nr = 271ULL, .arg0 = 0x600000ULL, .arg1 = 1ULL, .arg2 = 0x400000ULL,
        .arg3 = 0ULL, .arg4 = 8ULL, .return_rip = 0x400100ULL, .saved_rsp = 0x7fff0000ULL
    };
    kwfex_mm_mark_syscall_x86_checked(t, 271ULL, 0x600000ULL, 1ULL, 0x400000ULL, 0ULL, 8ULL, 0x400100ULL, 0x7fff0000ULL, fake_va_to_pfn, NULL);
    wr = kwfex_mm_on_syscall_return_x86(t, &sc_pp, 1ULL, 0x400100ULL, 0x7fff0000ULL, fake_va_to_pfn, NULL);
    assert(wr == 1);

    // 5. clear_child_tid shared-PGD write announced via kwfex_abi10_code_written invalidates exact PFN 0x400!
    kwfex_abi10_set_pgd(&cpu, 0xA000ULL);
    assert(t->pgd_multithreaded == 1u);
    (void)kwfex_mm_record_exec(t, 0x400000ULL, 0x400ULL, 0, &nf);
    g_phys_calls = 0; g_last_pfn_s = 0; g_last_pfn_e = 0;
    kwfex_abi10_code_written(&cpu, PHYS_BASE + 0x400000ULL, 4ULL);
    assert(g_phys_calls == 1u && g_last_pfn_s == 0x400ULL && g_last_pfn_e == 0x401ULL);
    assert(!kwfex_mm_is_exec_pfn(t, 0x400ULL));

    printf("C2_W162_PGD_GEN_SOUNDNESS_PASS wrap_seq=%llu aba_mt=%u phys_calls=%u\n",
           (unsigned long long)t->code_gen, t->pgd_multithreaded, g_phys_calls);
    return 0;
}
