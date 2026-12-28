#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Wire two direct kernel writes into KWFEX's existing exact-PFN hook."""

from pathlib import Path
import sys


if len(sys.argv) != 2:
    raise SystemExit("usage: apply-kernel-code-write-hooks.py LINUX_SRC")

linux = Path(sys.argv[1])


def replace_once(path: Path, before: str, after: str, marker: str) -> None:
    content = path.read_text()
    if marker in content or content.count(before) != 1:
        raise SystemExit(f"unexpected or already patched kernel source: {path}")
    path.write_text(content.replace(before, after, 1))


tlb = linux / "arch/wasm/mm/tlb.c"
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

print("Applied exact-PFN notifications for copy_to_user_page and WASM futex writes")
