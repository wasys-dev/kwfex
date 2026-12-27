/* SPDX-License-Identifier: MIT */
.intel_syntax noprefix
.global _start
.text
_start:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+begin]
    mov edx, begin_end-begin
    syscall

    mov eax, 57
    syscall
    test eax, eax
    jz child
    js fail
    mov r12d, eax
    mov edi, eax
    lea rsi, [rip+child_status]
    xor edx, edx
    xor r10d, r10d
    mov eax, 61
    syscall
    cmp eax, r12d
    jne fail
    mov eax, [rip+child_status]
    test eax, eax
    jne fail

    mov eax, 1
    mov edi, 1
    lea rsi, [rip+passed]
    mov edx, passed_end-passed
    syscall
    jmp power_down

child:
    lea rdi, [rip+path]
    lea rsi, [rip+args]
    xor edx, edx
    mov eax, 59
    syscall
    mov edi, 127
    mov eax, 60
    syscall
    ud2

fail:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+failed]
    mov edx, failed_end-failed
    syscall
    jmp power_down

power_down:
    mov edi, 0xfee1dead
    mov esi, 0x28121969
    mov edx, 0x4321fedc
    xor r10d, r10d
    mov eax, 169
    syscall
    ud2

.section .rodata
path: .asciz "/app"
busybox: .asciz "busybox"
input: .asciz "/data/input.txt"
sort: .asciz "sort"
sha256sum: .asciz "sha256sum"
.balign 8
args:
    .quad busybox
#ifdef BUSYBOX_SORT
    .quad sort
#elif defined(BUSYBOX_SHA256SUM)
    .quad sha256sum
#else
#error "select a BusyBox applet"
#endif
    .quad input
    .quad 0
begin: .ascii "BB_STDOUT_BEGIN\n"
begin_end:
passed: .ascii "BB_STDOUT_END\nCPU_PASS\n"
passed_end:
failed: .ascii "BB_STDOUT_END\nCPU_FAIL\n"
failed_end:

.data
.balign 4
child_status: .long -1
