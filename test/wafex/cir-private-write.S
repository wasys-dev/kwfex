// SPDX-License-Identifier: MIT
// Static x86-64 Linux fixture. Run with p (private), t (private after
// pre-touching 64 pages), s (shared), or x (private but cross-page).
// Each store path uses a distinct guest PC so the
// sidecar's promotion counters do not conflate the controls.
.global _start
.text
_start:
    cmpq $2, (%rsp)
    jne fail
    mov 16(%rsp), %rax
    movzbl (%rax), %r15d
    cmp $'p', %r15d
    je setup
    cmp $'t', %r15d
    je setup
    cmp $'s', %r15d
    je setup
    cmp $'x', %r15d
    jne fail
setup:
    mov $9, %eax                 // mmap
    xor %edi, %edi
    mov $8192, %esi
    cmp $'t', %r15d
    jne 7f
    mov $262144, %esi
7:  mov %esi, %r14d              // mapping length
    mov $3, %edx                 // PROT_READ | PROT_WRITE
    mov $0x22, %r10d            // MAP_PRIVATE | MAP_ANONYMOUS
    cmp $'s', %r15d
    jne 1f
    mov $0x21, %r10d            // MAP_SHARED | MAP_ANONYMOUS
1:  mov $-1, %r8
    xor %r9d, %r9d
    syscall
    test %rax, %rax
    js fail
    mov %rax, %r12               // mapping base
    mov %rax, %r13
    cmp $'t', %r15d
    jne 8f
    xor %ecx, %ecx
9:  movb $0, (%r12,%rcx)
    add $4096, %rcx
    cmp $262144, %rcx
    jne 9b
8:
    cmp $'x', %r15d
    jne 2f
    add $4092, %r13              // 8-byte store crosses a page
2:  movq $0, (%r13)             // fault in / dirty every target page
    mov $1, %esi
3:  mov %r13, %rdi
    // The store stubs jump directly back here without writing the stack.
    cmp $'p', %r15d
    je 4f
    cmp $'t', %r15d
    je 4f
    cmp $'s', %r15d
    je 5f
    jmp cross_store
4:  jmp private_store
5:  jmp shared_store
6:  inc %esi
    cmp $17, %esi
    jne 3b
    cmpq $16, (%r13)
    jne fail
    mov $11, %eax                // munmap
    mov %r12, %rdi
    mov %r14d, %esi
    syscall
    test %eax, %eax
    jne fail
    cmp $'p', %r15d
    je private_ok
    cmp $'t', %r15d
    je pretouch_ok
    cmp $'s', %r15d
    je shared_ok
    lea cross_msg(%rip), %rsi
    mov $cross_len, %edx
    jmp report
private_ok:
    lea private_msg(%rip), %rsi
    mov $private_len, %edx
    jmp report
pretouch_ok:
    lea pretouch_msg(%rip), %rsi
    mov $pretouch_len, %edx
    jmp report
shared_ok:
    lea shared_msg(%rip), %rsi
    mov $shared_len, %edx
report:
    mov $1, %eax                 // write
    mov $1, %edi
    syscall
    xor %edi, %edi
    jmp exit
fail:
    mov $1, %edi
exit:
    mov $60, %eax                // exit
    syscall
    ud2

// Keep each target outside the dispatcher's two-page input window. The
// target then starts a separate compiled block even with multiblock enabled.
.p2align 12
.space 4096, 0x90
private_store:
    mov %rsi, (%rdi)
    jmp 6b
.p2align 12
.space 4096, 0x90
shared_store:
    mov %rsi, (%rdi)
    jmp 6b
.p2align 12
.space 4096, 0x90
cross_store:
    mov %rsi, (%rdi)
    jmp 6b
.section .rodata
private_msg: .ascii "CIR_PRIVATE_FIXTURE_P_OK\n"
.set private_len, .-private_msg
pretouch_msg: .ascii "CIR_PRIVATE_FIXTURE_T_OK\n"
.set pretouch_len, .-pretouch_msg
shared_msg: .ascii "CIR_PRIVATE_FIXTURE_S_OK\n"
.set shared_len, .-shared_msg
cross_msg: .ascii "CIR_PRIVATE_FIXTURE_X_OK\n"
.set cross_len, .-cross_msg
.section .note.GNU-stack,"",@progbits
