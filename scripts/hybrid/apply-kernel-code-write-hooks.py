#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Wire direct kernel writes into KWFEX's existing exact-PFN hook."""

from pathlib import Path
import sys


if len(sys.argv) != 2:
    raise SystemExit("usage: apply-kernel-code-write-hooks.py LINUX_SRC")

linux = Path(sys.argv[1])


def replace_once(path: Path, before: str, after: str, marker: str) -> None:
    content = path.read_text()
    if marker in content or content.count(before) != 1:
        raise SystemExit(
            f"unexpected or already patched kernel source: {path} "
            f"(marker={marker!r}, marker_present={marker in content}, "
            f"before_count={content.count(before)})"
        )
    path.write_text(content.replace(before, after, 1))


tlb = linux / "arch/wasm/mm/tlb.c"
replace_once(
    tlb,
    """#include <asm/tlbflush.h>
""",
    """#include <asm/tlbflush.h>
#include <asm/kw_mtrack.h>

/* KWFEX-only bridge; defined by kwfex_abi10_forwarders.c. */
extern void kw_flush_tlb_mm(struct kw_cpu *cpu);
""",
    "extern void kw_flush_tlb_mm(struct kw_cpu *cpu);",
)
replace_once(
    tlb,
    """void flush_tlb_mm(struct mm_struct *mm)
{
\tif (mm == kw_loaded_mm)
\t\tkw_flush_tlb_all(wasm_kw_cpu);
}
""",
    """void flush_tlb_mm(struct mm_struct *mm)
{
\tif (mm == kw_loaded_mm)
\t\tkw_flush_tlb_mm(wasm_kw_cpu);
}
""",
    "kw_flush_tlb_mm(wasm_kw_cpu); /* single-vCPU scoped flush_tlb_mm */",
)
replace_once(
    tlb,
    """void flush_icache_user_page(struct vm_area_struct *vma, struct page *page,
			    unsigned long addr, int len)
{
	if (vma->vm_flags & VM_SHARED)
		flush_tlb_all();
	else if (vma->vm_flags & VM_EXEC)
		flush_tlb_range(vma, addr & PAGE_MASK, PAGE_ALIGN(addr + len));
}
""",
    """void flush_icache_user_page(struct vm_area_struct *vma, struct page *page,
			    unsigned long addr, int len)
{
#ifdef CONFIG_WASM_X86
	/* copy_to_user_page() wrote through the kernel mapping. TLB flushing
	 * cannot retire kwemu's physical-PFN code cache across aliases/ASIDs.
	 * WASM has a direct map; notify the exact destination page after memcpy.
	 */
	kw_wrote_user(page_address(page), PAGE_SIZE);
#endif
	if (vma->vm_flags & VM_SHARED)
		flush_tlb_all();
	else if (vma->vm_flags & VM_EXEC)
		flush_tlb_range(vma, addr & PAGE_MASK, PAGE_ALIGN(addr + len));
}
""",
    "kw_wrote_user(page_address(page), PAGE_SIZE);",
)

futex = linux / "arch/wasm/include/asm/futex.h"
replace_once(
    futex,
    """	*uval = oldval;
	__atomic_compare_exchange_n(p, uval, newval, false, __ATOMIC_SEQ_CST,
				    __ATOMIC_SEQ_CST);
	return 0;
""",
    """	*uval = oldval;
	if (__atomic_compare_exchange_n(p, uval, newval, false, __ATOMIC_SEQ_CST,
					__ATOMIC_SEQ_CST))
		kw_wrote_user(p, sizeof(*p));
	return 0;
""",
    "kw_wrote_user(p, sizeof(*p));",
)

replace_once(
    futex,
    """	*oval = old;
	return 0;
}

#endif /* _ASM_WASM_FUTEX_H */
""",
    """	kw_wrote_user(p, sizeof(*p));
	*oval = old;
	return 0;
}

#endif /* _ASM_WASM_FUTEX_H */
""",
    "kw_wrote_user(p, sizeof(*p));\n\t*oval = old;",
)

iter_src = linux / "lib/iov_iter.c"
replace_once(
    iter_src,
    "#include <linux/iov_iter.h>\n",
    "#include <linux/iov_iter.h>\n#include <asm/cacheflush.h>\n",
    "#include <asm/cacheflush.h>",
)

# ITER_BVEC and the other kernel-backed iterator types use direct memory
# callbacks, not raw_copy_to_user(). Notify after each committed copy. The
# callback receives one page-bounded span from iterate_bvec()/iterate_folioq().
replace_once(
    iter_src,
    """\tmemcpy(iter_to, from + progress, len);
\treturn 0;
}

static __always_inline
size_t memcpy_from_iter""",
    """\tmemcpy(iter_to, from + progress, len);
\tkw_wrote_user(iter_to, len); /* direct iterator destination */
\treturn 0;
}

static __always_inline
size_t memcpy_from_iter""",
    "kw_wrote_user(iter_to, len); /* direct iterator destination */",
)
replace_once(
    iter_src,
    """\tmemcpy(to + progress, iter_from, len);
\treturn 0;
}

/*
 * fault_in_iov_iter_readable""",
    """\tmemcpy(to + progress, iter_from, len);
\tkw_wrote_user(to + progress, len); /* direct iterator source copy */
\treturn 0;
}

/*
 * fault_in_iov_iter_readable""",
    "kw_wrote_user(to + progress, len); /* direct iterator source copy */",
)
replace_once(
    iter_src,
    """\treturn copy_mc_to_kernel(iter_to, from + progress, len);
}""",
    """\tsize_t left = copy_mc_to_kernel(iter_to, from + progress, len);
\tif (left < len)
\t\tkw_wrote_user(iter_to, len - left);
\treturn left;
}""",
    "kw_wrote_user(iter_to, len - left);",
)
replace_once(
    iter_src,
    """\tmemcpy_flushcache(to + progress, iter_from, len);
\treturn 0;
}""",
    """\tmemcpy_flushcache(to + progress, iter_from, len);
\tkw_wrote_user(to + progress, len); /* flushcache iterator write */
\treturn 0;
}""",
    "kw_wrote_user(to + progress, len); /* flushcache iterator write */",
)
replace_once(
    iter_src,
    """\tmemset(iter_to, 0, len);
\treturn 0;
}""",
    """\tmemset(iter_to, 0, len);
\tkw_wrote_user(iter_to, len); /* iterator zero */
\treturn 0;
}""",
    "kw_wrote_user(iter_to, len); /* iterator zero */",
)

# Add the synchronous barrier before each pinned mutation while preserving
# the kernel patch's exact-PFN post-write notification.
fault = linux / "arch/wasm/mm/fault.c"
replace_once(
    fault,
    "#include <asm/kwcpu.h>\n",
    "#include <asm/kwcpu.h>\n#include <asm/kw_mtrack.h>\n",
    "#include <asm/kw_mtrack.h>",
)
replace_once(
    fault,
    """\t\tif (!p)
\t\t\tbreak;
\t\tmemcpy(p, from, len);
\t\tkw_wrote_user(p, len);""",
    """\t\tif (!p)
\t\t\tbreak;
\t\tkw_before_user_write(p, len);
\t\tmemcpy(p, from, len);
\t\tkw_wrote_user(p, len);""",
    "kw_before_user_write(p, len); /* raw_copy_to_user pre-store */",
)
replace_once(
    fault,
    """\t\tif (!p)
\t\t\tbreak;
\t\tmemset(p, 0, len);
\t\tkw_wrote_user(p, len);""",
    """\t\tif (!p)
\t\t\tbreak;
\t\tkw_before_user_write(p, len);
\t\tmemset(p, 0, len);
\t\tkw_wrote_user(p, len);""",
    "kw_before_user_write(p, len); /* __clear_user pre-store */",
)

uaccess_h = linux / "arch/wasm/include/asm/uaccess.h"
replace_once(
    uaccess_h,
    "#include <asm/errno.h>\n",
    "#include <asm/errno.h>\n#include <asm/kw_mtrack.h>\n",
    "#include <asm/kw_mtrack.h>",
)
replace_once(
    uaccess_h,
    """\t\tvoid *p = kw_user_addr(to, size, true);

\t\tif (unlikely(!p))
\t\t\treturn -EFAULT;
\t\tswitch (size) {""",
    """\t\tvoid *p = kw_user_addr(to, size, true);

\t\tif (unlikely(!p))
\t\t\treturn -EFAULT;
\t\tkw_before_user_write(p, size);
\t\tswitch (size) {""",
    "kw_before_user_write(p, size); /* aligned put_user pre-store */",
)

replace_once(
    futex,
    """\t*uval = oldval;
\tif (__atomic_compare_exchange_n(p, uval, newval, false, __ATOMIC_SEQ_CST,""",
    """\t*uval = oldval;
\tkw_before_user_write(p, sizeof(*p));
\tif (__atomic_compare_exchange_n(p, uval, newval, false, __ATOMIC_SEQ_CST,""",
    "kw_before_user_write(p, sizeof(*p)); /* futex cmpxchg pre-store */",
)
replace_once(
    futex,
    """\tswitch (op) {
\tcase FUTEX_OP_SET:""",
    """\tkw_before_user_write(p, sizeof(*p));
\tswitch (op) {
\tcase FUTEX_OP_SET:""",
    "kw_before_user_write(p, sizeof(*p));\n\tswitch (op) {",
)
replace_once(
    futex,
    "#include <asm/errno.h>\n",
    "#include <asm/errno.h>\n#include <asm/cacheflush.h>\n#include <asm/kw_mtrack.h>\n",
    "#include <asm/kw_mtrack.h>",
)

for path, before, after, marker in [
    (iter_src,
     "\tmemcpy(iter_to, from + progress, len);\n\tkw_wrote_user(iter_to, len); /* direct iterator destination */",
     "\tkw_before_user_write(iter_to, len);\n\tmemcpy(iter_to, from + progress, len);\n\tkw_wrote_user(iter_to, len); /* direct iterator destination */",
     "kw_before_user_write(iter_to, len); /* direct iterator pre-store */"),
    (iter_src,
     "\tmemcpy(to + progress, iter_from, len);\n\tkw_wrote_user(to + progress, len); /* direct iterator source copy */",
     "\tkw_before_user_write(to + progress, len);\n\tmemcpy(to + progress, iter_from, len);\n\tkw_wrote_user(to + progress, len); /* direct iterator source copy */",
     "kw_before_user_write(to + progress, len); /* direct iterator pre-store */"),
    (iter_src,
     "\tsize_t left = copy_mc_to_kernel(iter_to, from + progress, len);",
     "\tkw_before_user_write(iter_to, len);\n\tsize_t left = copy_mc_to_kernel(iter_to, from + progress, len);",
     "kw_before_user_write(iter_to, len); /* copy_mc iterator pre-store */"),
    (iter_src,
     "\tmemcpy_flushcache(to + progress, iter_from, len);\n\tkw_wrote_user(to + progress, len); /* flushcache iterator write */",
     "\tkw_before_user_write(to + progress, len);\n\tmemcpy_flushcache(to + progress, iter_from, len);\n\tkw_wrote_user(to + progress, len); /* flushcache iterator write */",
     "kw_before_user_write(to + progress, len); /* flushcache iterator pre-store */"),
    (iter_src,
     "\tmemset(iter_to, 0, len);\n\tkw_wrote_user(iter_to, len); /* iterator zero */",
     "\tkw_before_user_write(iter_to, len);\n\tmemset(iter_to, 0, len);\n\tkw_wrote_user(iter_to, len); /* iterator zero */",
     "kw_before_user_write(iter_to, len); /* iterator zero pre-store */"),
]:
    replace_once(path, before, after, marker)

generic_cacheflush = linux / "include/asm-generic/cacheflush.h"
replace_once(
    generic_cacheflush,
    "#include <linux/instrumented.h>\n",
    """#include <linux/instrumented.h>
#ifdef CONFIG_WASM_X86
#include <asm/kw_mtrack.h>
#define kwfex_before_copy_to_user_page(p, len) kw_before_user_write((p), (len))
#else
#define kwfex_before_copy_to_user_page(p, len) do { } while (0)
#endif
""",
    "#define kwfex_before_copy_to_user_page(p, len)",
)
replace_once(
    generic_cacheflush,
    """\t\tinstrument_copy_to_user((void __user *)dst, src, len); \\
\t\tmemcpy(dst, src, len); \\""",
    """\t\tinstrument_copy_to_user((void __user *)dst, src, len); \\
\t\tkwfex_before_copy_to_user_page(dst, len); \\
\t\tmemcpy(dst, src, len); \\""",
    "kwfex_before_copy_to_user_page(dst, len); /* copy_to_user_page pre-store */",
)

process_vm = linux / "mm/process_vm_access.c"
replace_once(
    process_vm,
    "#include <linux/syscalls.h>\n",
    "#include <linux/syscalls.h>\n#include <asm/cacheflush.h>\n",
    "#include <asm/cacheflush.h>",
)
replace_once(
    process_vm,
    """\t\tif (vm_write) {
\t\t\tcopied = copy_page_from_iter(page, offset, copy, iter);
\t\t\tflush_dcache_page(page);
\t\t} else""",
    """\t\tif (vm_write) {
\t\t\tvoid *dest = page_address(page) + offset;
\t\t\tkw_before_user_write(dest, copy);
\t\t\tcopied = copy_page_from_iter(page, offset, copy, iter);
\t\t\tflush_dcache_page(page);
\t\t} else""",
    "kw_before_user_write(dest, copy); /* process_vm_access pre-store */",
)

rmap = linux / "mm/rmap.c"
replace_once(
    rmap,
    "#include <linux/mm.h>\n",
    "#include <linux/mm.h>\n#ifdef CONFIG_WASM_X86\n#include <asm/kw_mtrack.h>\n#endif\n",
    "#include <asm/kw_mtrack.h>",
)
replace_once(
    rmap,
    """\tVM_WARN_ON_FOLIO(!folio_test_anon(folio), folio);

\t__folio_add_rmap(folio, page, nr_pages, vma, level);""",
    """\tVM_WARN_ON_FOLIO(!folio_test_anon(folio), folio);
#ifdef CONFIG_WASM_X86
\tkw_before_mapping_change(page_address(page),
\t\t\t\t (unsigned long)nr_pages << PAGE_SHIFT);
#endif

\t__folio_add_rmap(folio, page, nr_pages, vma, level);""",
    "kw_before_mapping_change(page_address(page),",
)
replace_once(
    rmap,
    """\tVM_WARN_ON_FOLIO(folio_test_hugetlb(folio), folio);
\tVM_WARN_ON_FOLIO(!exclusive && !folio_test_locked(folio), folio);""",
    """\tVM_WARN_ON_FOLIO(folio_test_hugetlb(folio), folio);
\tVM_WARN_ON_FOLIO(!exclusive && !folio_test_locked(folio), folio);
#ifdef CONFIG_WASM_X86
\tkw_before_mapping_change(page_address(&folio->page),
\t\t\t\t (unsigned long)folio_nr_pages(folio) << PAGE_SHIFT);
#endif""",
    "kw_before_mapping_change(page_address(&folio->page),",
)

kwshm = linux / "drivers/misc/kwshm.c"
replace_once(
    kwshm,
    "#include <asm/wasm.h>\n",
    "#include <asm/wasm.h>\n#include <asm/kwcpu.h>\n#include <asm/kw_emu.h>\n",
    "#include <asm/kw_emu.h>",
)
replace_once(
    kwshm,
    """\te->id = id;
\terr = kwshm_attach(e, &e->pins);
\tif (err)
\t\tgoto err_id;""",
    """\te->id = id;
\tkw_x64_kwshm_export_change(wasm_kw_cpu, 1);
\terr = kwshm_attach(e, &e->pins);
\tif (err) {
\t\tkw_x64_kwshm_export_change(wasm_kw_cpu, -1);
\t\tgoto err_id;
\t}""",
    "kw_x64_kwshm_export_change(wasm_kw_cpu, 1);",
)
replace_once(
    kwshm,
    """\tkwshm_host_detach(e->id);\t/* the host lets go first */
\tidr_remove(&kwshm_ids, e->id);""",
    """\tkwshm_host_detach(e->id);\t/* the host lets go first */
\tkw_x64_kwshm_export_change(wasm_kw_cpu, -1);
\tidr_remove(&kwshm_ids, e->id);""",
    "kw_x64_kwshm_export_change(wasm_kw_cpu, -1);\n\tidr_remove(&kwshm_ids, e->id);",
)

arch_cacheflush = linux / "arch/wasm/include/asm/cacheflush.h"
replace_once(
    arch_cacheflush,
    """#include <linux/types.h>

struct vm_area_struct;""",
    """#include <linux/types.h>
#include <asm/kw_mtrack.h>

struct vm_area_struct;""",
    "#include <asm/kw_mtrack.h>",
)
kw_mtrack_h = linux / "arch/wasm/include/asm/kw_mtrack.h"
if kw_mtrack_h.exists():
    raise SystemExit(f"unexpected pre-existing KWFEX MTrack header: {kw_mtrack_h}")
kw_mtrack_h.write_text('''/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_WASM_KW_MTRACK_H
#define _ASM_WASM_KW_MTRACK_H

#ifdef CONFIG_WASM_X86
#include <linux/compiler.h>
#include <linux/types.h>

void kw_x86_code_pre_write(const void *p, unsigned long len);
void kw_x86_code_mapping_changed(const void *p, unsigned long len);

static __always_inline void kw_before_user_write(const void *p,
\t\t\t\t\t\t unsigned long len)
{
\tkw_x86_code_pre_write(p, len);
}

static __always_inline void kw_before_mapping_change(const void *p,
\t\t\t\t\t\t     unsigned long len)
{
\tkw_x86_code_mapping_changed(p, len);
}
#else
static __always_inline void kw_before_user_write(const void *,
\t\t\t\t\t\t unsigned long) { }
static __always_inline void kw_before_mapping_change(const void *,
\t\t\t\t\t\t     unsigned long) { }
#endif

#endif
''')

x86_cpu = linux / "arch/wasm/kernel/x86_cpu.c"
replace_once(
    x86_cpu,
    """void kw_x86_code_written(const void *p, unsigned long len)
{
\tpreempt_disable();
\tkw_x64_code_written(wasm_kw_cpu, (unsigned long)p, len);
\tpreempt_enable();
}""",
    """void kw_x86_code_written(const void *p, unsigned long len)
{
\tpreempt_disable();
\tkw_x64_code_written(wasm_kw_cpu, (unsigned long)p, len);
\tpreempt_enable();
}

void kw_x86_code_pre_write(const void *p, unsigned long len)
{
\tpreempt_disable();
\tkw_x64_code_pre_write(wasm_kw_cpu, (unsigned long)p, len);
\tpreempt_enable();
}

void kw_x86_code_mapping_changed(const void *p, unsigned long len)
{
\tpreempt_disable();
\tkw_x64_code_mapping_changed(wasm_kw_cpu, (unsigned long)p, len);
\tpreempt_enable();
}""",
    "void kw_x86_code_pre_write(const void *p, unsigned long len)",
)

arch_mm_makefile = linux / "arch/wasm/mm/Makefile"
replace_once(
    arch_mm_makefile,
    "obj-y += tlb.o\n",
    "obj-y += tlb.o\nobj-y += kwfex_mtrack.o\n",
    "obj-y += kwfex_mtrack.o",
)
kwfex_mtrack = linux / "arch/wasm/mm/kwfex_mtrack.c"
if kwfex_mtrack.exists():
    raise SystemExit(f"unexpected pre-existing KWFEX MTrack source: {kwfex_mtrack}")
kwfex_mtrack.write_text('''// SPDX-License-Identifier: GPL-2.0-only
/* KWFEX's Linux-owned, fail-closed ExternalMM mapping proof. */
#include <linux/mm.h>
#include <linux/page-flags.h>
#include <linux/sched/mm.h>
#include <asm/kwcpu.h>
#include <asm/kw_emu.h>
#include <asm/pgtable.h>

int kw_x64_mtrack_single_private_anon_rwx(struct kw_cpu *cpu, uint64_t va,
                                          uint64_t expected_pfn)
{
#if defined(CONFIG_NO_PAGE_MAPCOUNT)
\treturn 0;
#else
\tstruct mm_struct *mm = current->mm;
\tstruct vm_area_struct *vma;
\tpgd_t *pgd;
\tp4d_t *p4d;
\tpud_t *pud;
\tpmd_t *pmd;
\tpte_t *ptep;
\tspinlock_t *ptl;
\tpte_t pte;
\tstruct page *page;
\tint good = 0;

\tif (!cpu || cpu != wasm_kw_cpu || !mm ||
\t    cpu->pgd != __pa(mm->pgd) || va >= TASK_SIZE ||
\t    expected_pfn == 0 || expected_pfn == ~0ULL)
\t\treturn 0;

\t/* Serialize VMA/PTE changes and future fork mappings during the proof. */
\tmmap_write_lock(mm);
\tvma = find_vma(mm, va);
\tif (!vma || va < vma->vm_start || va >= vma->vm_end ||
\t    !vma_is_anonymous(vma) || (vma->vm_flags & VM_SHARED) ||
\t    (vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)) !=
\t\t(VM_READ | VM_WRITE | VM_EXEC))
\t\tgoto out_unlock_mm;

\tpgd = pgd_offset(mm, va);
\tif (pgd_none(*pgd) || pgd_bad(*pgd))
\t\tgoto out_unlock_mm;
\tp4d = p4d_offset(pgd, va);
\tif (p4d_none(*p4d) || p4d_bad(*p4d))
\t\tgoto out_unlock_mm;
\tpud = pud_offset(p4d, va);
\tif (pud_none(*pud) || pud_bad(*pud) || pud_leaf(*pud))
\t\tgoto out_unlock_mm;
\tpmd = pmd_offset(pud, va);
\t/* Wasm has no PMD leaf/devmap mappings today. Reject any future
\t * architecture leaf before taking a PTE lock.
\t */
\tif (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_leaf(*pmd))
\t\tgoto out_unlock_mm;

\tptep = pte_offset_map_lock(mm, pmd, va, &ptl);
\tif (!ptep)
\t\tgoto out_unlock_mm;
\tpte = ptep_get(ptep);
\tif (!pte_present(pte) || !pte_user(pte) || !pte_read(pte) ||
\t    !pte_write(pte) || !pte_exec(pte) || pte_pfn(pte) != expected_pfn)
\t\tgoto out_unlock_pte;
\tpage = vm_normal_page(vma, va, pte);
\tif (!page || !PageAnon(page) || folio_test_ksm(page_folio(page)) ||
\t    PageCompound(page) || folio_mapcount(page_folio(page)) != 1)
\t\tgoto out_unlock_pte;
\tgood = 1;

out_unlock_pte:
\tpte_unmap_unlock(ptep, ptl);
out_unlock_mm:
\tmmap_write_unlock(mm);
\treturn good;
#endif
}
''')

print("Applied opt-in MTrack pre-write hooks, anonymous-map proof, alias revocation, and kwshm export tracking")
