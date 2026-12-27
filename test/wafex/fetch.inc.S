/* SPDX-License-Identifier: MIT */
    mov edi, 0
    mov esi, 8192
    mov edx, 3
    mov r10d, 34
    mov r8d, -1
    mov r9d, 0
    mov eax, 9
    syscall
    cmp rax, 0
    jle bad
    mov rbx, rax
    mov rsi, rax
    mov edi, 0x1002
    mov eax, 158
    syscall
    cmp eax, 0
    jne bad
    lea rsi, [rbx+4096]
    mov edi, 0x1001
    mov eax, 158
    syscall
    cmp eax, 0
    jne bad
fs_seed:
    mov dword ptr fs:[8], 19
gs_seed:
    mov dword ptr gs:[8], 23
    mov eax, 57
    syscall
    cmp eax, 0
    je fetch_child
    jl bad
    mov r12d, eax
    mov edi, eax
    lea rsi, [rbx+16]
    mov edx, 0
    mov r10d, 0
    mov eax, 61
    syscall
    cmp eax, r12d
    jne bad
    mov eax, [rbx+16]
#ifdef FETCH_NX
    cmp eax, 11
#else
    cmp eax, (37 << 8)
#endif
    jne bad
    mov eax, fs:[8]
    cmp eax, 19
    jne bad
    mov eax, gs:[8]
    cmp eax, 23
    jne bad
    lea rsi, [rip+pass]
    jmp print
fetch_child:
    mov eax, fs:[8]
    mov ecx, gs:[8]
    add eax, ecx
    cmp eax, 42
    jne bad
    mov dword ptr fs:[8], 99
    mov eax, fs:[8]
    cmp eax, 99
    jne bad
#if defined(FETCH_CROSS)
    /* Fault-around can prepopulate both ELF pages. Keep the first resident
       while removing the second PTE without changing its executable VMA. */
    mov eax, [rip+first_page]
    lea rdi, [rip+second_page]
    mov esi, 4096
    mov edx, 4
    mov eax, 28
    syscall
    cmp eax, 0
    jne bad
#elif defined(FETCH_NX) || defined(FETCH_EDGE)
    lea rdi, [rip+second_page]
    mov esi, 4096
    mov edx, 1
    mov eax, 10
    syscall
    cmp eax, 0
    jne bad
    /* Populate the PTE so denial is a present, non-executable page. */
    mov eax, [rip+second_page]
#elif defined(FETCH_SMC)
    lea rdi, [rip+first_page]
    mov esi, 4096
    mov edx, 7
    mov eax, 10
    syscall
    cmp eax, 0
    jne bad
    lea rbx, [rip+edited]
    mov r14d, 0
    jmp edited
#endif
    jmp prefix_start
child_done:
    mov edi, 37
    mov eax, 60
    syscall
    ud2
    .balign 4096, 0x90
first_page:
#ifdef FETCH_SMC
rewrite:
    mov dword ptr [rbx+1], 73
edited:
    mov eax, 11
    cmp r14d, 0
    jne changed
    cmp eax, 11
    jne bad
    mov r14d, 1
    jmp rewrite
changed:
    cmp eax, 73
    jne bad
    jmp child_done
#endif
    .org first_page + 4070, 0x90
landing:
    jmp child_done
    .org first_page + 4088, 0x90
prefix_start:
    mov r14d, 111
boundary:
#ifdef FETCH_EDGE
    jmp landing
#else
    mov eax, 42
    cmp eax, 42
    jne bad
    cmp r14d, 111
    jne bad
    jmp child_done
#endif
    .set second_page, first_page + 4096
    .org first_page + 4144, 0x90
