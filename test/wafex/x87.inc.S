/* SPDX-License-Identifier: MIT */
/* Use the actual Linux signal frame to install non-default x87 state.
   Neither the test adapter nor the compiler supplies register values. */
    mov edi, 10
    lea rsi, [rip+action]
    mov edx, 0
    mov r10d, 8
    mov eax, 13
    syscall
    cmp eax, 0
    jne bad
    mov edi, 1
    mov esi, 10
    mov eax, 62
    syscall
    cmp eax, 0
    jne bad
    mov eax, 57
    syscall
    cmp eax, 0
    je fp_child
    jl bad
    mov r12d, eax
    mov edi, eax
    lea rsi, [rip+child_status]
    mov edx, 0
    mov r10d, 0
    mov eax, 61
    syscall
    cmp eax, r12d
    jne bad
    cmp dword ptr [rip+child_status], 0
    jne bad
    call check_x87
    lea rsi, [rip+pass]
    jmp print
fp_child:
    mov eax, 39
    syscall
    call check_x87
reset_child:
    fninit
    mov edi, 0
    mov eax, 60
    syscall
    ud2
check_x87:
    sub rsp, 16
read_control:
    fnstcw [rsp]
    movzx eax, word ptr [rsp]
    cmp eax, 0x77f
    jne fp_fail
read_status:
    fnstsw ax
    movzx eax, ax
    cmp eax, 0x7501
    jne fp_fail
    add rsp, 16
    ret
fp_fail:
    mov edi, 98
    mov eax, 60
    syscall
    ud2
set_state:
    /* x86-64 ucontext.mcontext.fpregs = 40 + 184. FXSAVE uses
       logical slot order but physical occupancy bits. TOP is 6. */
    mov rbx, [rdx+224]
    mov dword ptr [rbx], 0x7501077f
    mov dword ptr [rbx+4], 0xc1
    mov qword ptr [rbx+8], 0x12345678
    mov rax, 0x8000000000000000
    mov [rbx+32], rax
    mov qword ptr [rbx+40], 0x3fff
    mov qword ptr [rbx+48], 0
    mov qword ptr [rbx+56], 0x8000
    mov [rbx+64], rax
    mov qword ptr [rbx+72], 0x7fff
    ret
restore:
    mov eax, 15
    syscall
    ud2
.data
.balign 8
action: .quad set_state, 0x04000004, restore, 0
child_status: .long -1
.text
