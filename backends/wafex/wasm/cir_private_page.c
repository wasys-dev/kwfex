// SPDX-License-Identifier: MIT
/* Built with the guest kernel's Kbuild, never as a userspace shim.
 * This is a read-only authorization check. It does not fault pages in, take
 * references on behalf of the caller, or change page table permissions.
 * The caller must remain in the same synchronous, single CPU user run until
 * the checked store is complete. No pointer is returned to the caller.
 */
#include <linux/mm.h>
#include <linux/page-flags.h>
#include <linux/sched.h>
#include <linux/pgtable.h>
#include <linux/irqflags.h>

#ifdef CONFIG_SMP
#error "CIR private write experiment requires a non-SMP kernel"
#endif

/* Hold the MM read lock and suppress preemption/interrupts from the first
 * probe through the final commit. The interpreter does not sleep or call
 * the host while this transaction is open. No MM reference escapes. */
static struct mm_struct *cir_locked_mm;
static unsigned long cir_irq_flags;

int kwfex_cir_private_begin(unsigned long pgd_phys)
{
	unsigned long flags;
	struct mm_struct *mm;

	local_irq_save(flags);
	mm = current->mm;
	if (cir_locked_mm || !mm || __pa(mm->pgd) != pgd_phys ||
	    !mmap_read_trylock(mm)) {
		local_irq_restore(flags);
		return 0;
	}
	cir_irq_flags = flags;
	cir_locked_mm = mm;
	return 1;
}

void kwfex_cir_private_end(void)
{
	struct mm_struct *mm = cir_locked_mm;
	unsigned long flags = cir_irq_flags;

	cir_locked_mm = NULL;
	mmap_read_unlock(mm);
	local_irq_restore(flags);
}

int kwfex_cir_private_page(unsigned long pgd_phys, unsigned long va,
			   unsigned long expected_pfn)
{
	struct mm_struct *mm = cir_locked_mm;
	struct vm_area_struct *vma;
	struct page *page;
	struct folio *folio;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *ptep, pte;
	spinlock_t *ptl;
	int result = -7;

	if (!mm || mm != current->mm || !expected_pfn || __pa(mm->pgd) != pgd_phys)
		return -1;
	vma = vma_lookup(mm, va);
	if (!vma)
		return -2;
	if (!vma_is_anonymous(vma) || vma->vm_file)
		return -3;
	if ((vma->vm_flags & (VM_SHARED | VM_MAYSHARE | VM_EXEC | VM_IO |
			      VM_PFNMAP | VM_MIXEDMAP | VM_HUGETLB)) ||
	    (vma->vm_flags & (VM_READ | VM_WRITE)) != (VM_READ | VM_WRITE))
		return -4;

	pgd = pgd_offset(mm, va);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return -5;
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return -5;
	pud = pud_offset(p4d, va);
	if (pud_none(*pud) || pud_bad(*pud) || pud_leaf(*pud))
		return -5;
	pmd = pmd_offset(pud, va);
	if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_leaf(*pmd))
		return -5;
	ptep = pte_offset_map_lock(mm, pmd, va, &ptl);
	if (!ptep)
		return -6;
	pte = ptep_get(ptep);
	if (!pte_present(pte) || !pte_user(pte) || !pte_read(pte) ||
	    !pte_write(pte) || !pte_dirty(pte) || !pte_young(pte) ||
	    pte_exec(pte) || pte_special(pte) || pte_pfn(pte) != expected_pfn)
		goto unlock_pte;
	page = vm_normal_page(vma, va, pte);
	if (!page) {
		result = -8;
		goto unlock_pte;
	}
	if (!PageAnon(page) || !PageAnonExclusive(page)) {
		result = -9;
		goto unlock_pte;
	}
	folio = page_folio(page);
	/* Reject compound/KSM, pins and any second userspace mapping. */
	if (folio_test_large(folio) || folio_test_ksm(folio)) {
		result = -10;
		goto unlock_pte;
	}
	if (folio_mapcount(folio) != 1) {
		result = -11;
		goto unlock_pte;
	}
	if (folio_ref_count(folio) != 1) {
		result = -12;
		goto unlock_pte;
	}
	result = 1;
unlock_pte:
	pte_unmap_unlock(ptep, ptl);
	return result;
}
