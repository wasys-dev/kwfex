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

print("Applied scoped-mm TLB bridge and exact-PFN notifications for copy_to_user_page, futex, and direct iterator writes")
