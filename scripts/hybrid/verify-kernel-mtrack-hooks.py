#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fail closed unless the pinned Linux tree has every MTrack hook site."""

from pathlib import Path
import sys


if len(sys.argv) != 3:
    raise SystemExit("usage: verify-kernel-mtrack-hooks.py LINUX_SRC KERNEL_CONFIG")

root = Path(sys.argv[1])
config = Path(sys.argv[2]).read_text()
required = {
    "CONFIG_WASM_X86=y": "Wasm x86 adapter",
    "CONFIG_NR_CPUS=1": "single-CPU alias proof",
    "CONFIG_KWSHM=y": "kwshm export lifetime hook",
}
for setting, label in required.items():
    if setting not in config.splitlines():
        raise SystemExit(f"missing {label} configuration: {setting}")
if "CONFIG_NO_PAGE_MAPCOUNT=y" in config.splitlines():
    raise SystemExit("Linux page mapcount is unavailable; alias proof stays disabled")

checks = {
    "uaccess": (root / "arch/wasm/mm/fault.c",
                "kw_before_user_write(p, len);", 2),
    "put_user": (root / "arch/wasm/include/asm/uaccess.h",
                 "kw_before_user_write(p, size);", 1),
    "futex": (root / "arch/wasm/include/asm/futex.h",
              "kw_before_user_write(p, sizeof(*p));", 2),
    "copy_to_user_page": (root / "include/asm-generic/cacheflush.h",
                          "kwfex_before_copy_to_user_page(dst, len);", 1),
    "iov_iter": (root / "lib/iov_iter.c", "kw_before_user_write(", 5),
    "process_vm": (root / "mm/process_vm_access.c",
                   "kw_before_user_write(dest, copy);", 1),
    "kwshm_export_begin_end": (root / "drivers/misc/kwshm.c",
                               "kw_x64_kwshm_export_change(wasm_kw_cpu,", 3),
    "anonymous_alias_add": (root / "mm/rmap.c",
                            "kw_before_mapping_change(", 2),
    "linux_mapping_proof": (root / "arch/wasm/mm/kwfex_mtrack.c",
                            "folio_mapcount(page_folio(page)) != 1", 1),
    "ksm_exclusion": (root / "arch/wasm/mm/kwfex_mtrack.c",
                      "folio_test_ksm(page_folio(page))", 1),
    "pmd_leaf_rejection": (root / "arch/wasm/mm/kwfex_mtrack.c",
                           "pmd_leaf(*pmd)", 1),
    "active_mm_matches_cpu_pgd": (root / "arch/wasm/mm/kwfex_mtrack.c",
                                  "cpu->pgd != __pa(mm->pgd)", 1),
    "anonymous_private_vma": (root / "arch/wasm/mm/kwfex_mtrack.c",
                              "!vma_is_anonymous(vma) || (vma->vm_flags & VM_SHARED)", 1),
    "bridge_pre_write": (root / "arch/wasm/kernel/x86_cpu.c",
                         "kw_x64_code_pre_write(wasm_kw_cpu,", 1),
    "bridge_mapping_change": (root / "arch/wasm/kernel/x86_cpu.c",
                              "kw_x64_code_mapping_changed(wasm_kw_cpu,", 1),
    "process_vm_post_write": (root / "mm/process_vm_access.c",
                              "flush_dcache_page(page);", 1),
}

for name, (path, marker, minimum) in checks.items():
    if not path.is_file():
        raise SystemExit(f"missing {name} source: {path}")
    count = path.read_text().count(marker)
    if count < minimum:
        raise SystemExit(
            f"incomplete {name} hook in {path}: found {count}, need {minimum}"
        )

rmap_text = (root / "mm/rmap.c").read_text()
if rmap_text.count("kw_before_mapping_change(page_address(&folio->page),") != 1:
    raise SystemExit("anonymous rmap hook must pass the mapped folio data address")
if "kw_before_mapping_change(&folio->page," in rmap_text:
    raise SystemExit("anonymous rmap hook passes struct page instead of data address")

kwshm_text = (root / "drivers/misc/kwshm.c").read_text()
normal_detach = (
    "kw_x64_kwshm_export_change(wasm_kw_cpu, -1);\n"
    "\tidr_remove(&kwshm_ids, e->id);"
)
if kwshm_text.count(normal_detach) != 1:
    raise SystemExit("kwshm normal detach lacks its unique export-drop marker")

print("KWFEX_MTRACK_KERNEL_HOOKS_VERIFIED=1")
for name, (path, marker, minimum) in checks.items():
    count = path.read_text().count(marker)
    print(f"mtrack_hook {name} count={count} required={minimum}")
