// SPDX-License-Identifier: MIT
// Linux x86-64: execute, modify and replace the same virtual code page.
.global _start
.text
_start:
    xor %edi, %edi
    mov $4096, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp $-4095, %rax
    jae .fail
    mov %rax, %r12
    movl $0x00002ab8, (%r12)  // mov eax, 42
    movw $0xc300, 4(%r12)     // ret
    mov $5, %edx
    call .protect
    call *%r12
    cmp $42, %eax
    jne .fail
    mov $3, %edx
    call .protect
    movb $43, 1(%r12)
    mov $5, %edx
    call .protect
    call *%r12
    cmp $43, %eax
    jne .fail
    mov %r12, %rdi
    mov $4096, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne .fail
    mov %r12, %rdi
    mov $4096, %esi
    mov $3, %edx
    mov $0x32, %r10d           // MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp %r12, %rax
    jne .fail
    movl $0x00002cb8, (%r12)  // mov eax, 44
    movw $0xc300, 4(%r12)
    mov $5, %edx
    call .protect
    call *%r12
    cmp $44, %eax
    jne .fail
    mov %r12, %rdi
    mov $4096, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne .fail
    mov $1, %eax
    mov $1, %edi
    lea .ok(%rip), %rsi
    mov $.ok_end-.ok, %edx
    syscall
    xor %edi, %edi
    jmp .exit
.protect:
    mov %r12, %rdi
    mov $4096, %esi
    mov $10, %eax
    syscall
    test %rax, %rax
    jne .fail
    ret
.fail:
    mov $1, %edi
.exit:
    mov $60, %eax
    syscall
.section .rodata
.ok:
    .ascii "MAP_REBIND_FIXTURE_OK\n"
.ok_end:
.section .note.GNU-stack,"",@progbits
