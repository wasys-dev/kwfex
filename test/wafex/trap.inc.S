/* SPDX-License-Identifier: MIT */
/* Parent checks the actual Linux wait status, including default disposition. */
    mov eax, 57
    syscall
    cmp eax, 0
    je trap_child
    jl bad
    mov r12d, eax
    mov edi, eax
    lea rsi, [rip+trap_status]
    mov edx, 0
    mov r10d, 0
    mov eax, 61
    syscall
    cmp eax, r12d
    jne bad
    mov eax, [rip+trap_status]
    and eax, 0xffffff7f
#if defined(TRAP_DE) || defined(TRAP_OVERFLOW)
    cmp eax, 8
#elif defined(TRAP_UD)
    cmp eax, 4
#elif defined(TRAP_GP)
    cmp eax, 11
#endif
    jne bad
    lea rsi, [rip+pass]
    jmp print
trap_child:
    mov r12d, 70
    mov eax, 42
    mov edx, 0
    mov ecx, 0
#ifdef TRAP_OVERFLOW
    mov rax, 0x8000000000000000
    mov rdx, -1
    mov rcx, -1
#endif
    lea rbx, [rip+aligned_data]
    add r12d, 3
    cmp r12d, 74
fault_site:
#ifdef TRAP_DE
    div rcx
#elif defined(TRAP_OVERFLOW)
    idiv rcx
#elif defined(TRAP_UD)
    ud2
#elif defined(TRAP_GP)
    movaps xmm0, [rbx+1]
#endif
after_fault:
    mov edi, 99
    mov eax, 60
    syscall
    ud2
.data
.balign 16
aligned_data: .zero 32
trap_status: .long -1
.text
