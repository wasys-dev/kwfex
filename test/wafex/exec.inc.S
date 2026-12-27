/* SPDX-License-Identifier: MIT */
/* The supervisor owns shutdown. /app is an unmodified static Linux ELF. */
    mov eax, 57
    syscall
    cmp eax, 0
    je exec_child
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
    mov eax, [rip+child_status]
    cmp eax, 0
    jne bad
    lea rsi, [rip+pass]
    jmp print
exec_child:
    lea rdi, [rip+path]
    lea rsi, [rip+args]
    mov edx, 0
    mov eax, 59
    syscall
    mov edi, 127
    mov eax, 60
    syscall
    ud2
.section .rodata
path: .asciz "/app"
input: .asciz "73816425"
.balign 8
args: .quad path, input, 0
.data
child_status: .long -1
.text
