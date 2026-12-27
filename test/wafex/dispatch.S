/* SPDX-License-Identifier: MIT */
/* Only EXTERNAL_MM exercises data accesses in translated code. */
.intel_syntax noprefix
.global _start
.text
#ifdef PLAIN_RMW
#define SPLIT_SEED 0xffffff44
#else
#define SPLIT_SEED 0x11223344
#endif
#ifdef VECTOR_MM
/* Keep XMM15 live across fork. The child doubles each lane once before
   the faulting store, so a repeated prefix produces a different value. */
.macro seed_vector
    mov rax, 0x3b2a19084d5e6f78
    mov [rbx+81], rax
    mov rax, 0x89876543a10fedcb
    mov [rbx+89], rax
vector_seed:
    movdqu xmm15, [rbx+81]
.endm
.macro check_vector
vector_scratch:
    movdqu [rbx+128], xmm1
    mov rax, [rbx+128]
    mov r13, 0x765432109abcdef0
    cmp rax, r13
    jne bad
    mov rax, [rbx+136]
    mov r13, 0x130eca86421fdb96
    cmp rax, r13
    jne bad
.endm
.macro check_parent_vector
    /* wait4 must restore the parent's original XMM15, not its child's. */
    movq rax, xmm15
    mov r13, 0x3b2a19084d5e6f78
    cmp rax, r13
    jne bad
.endm
#endif
_start:
    mov eax, 39
    syscall
after_pid:
    cmp eax, 1
    jne bad
#ifdef X87_STATE
#include "x87.inc.S"
#elif defined(TRAP_MM)
#include "trap.inc.S"
#elif defined(EXEC_ELF)
#include "exec.inc.S"
#elif defined(FETCH_MM)
#include "fetch.inc.S"
#elif defined(REPLACE_MM)
    /* Replace just the first of two hot pages at the same virtual address. */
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
neighbor_seed:
    mov dword ptr [rbx+4104], 97
old_seed:
    mov dword ptr [rbx+8], 41
    mov eax, [rbx+8]
    cmp eax, 41
    jne bad
    mov rdi, rbx
    mov esi, 4096
    mov edx, 3
    mov r10d, 50
    mov r8d, -1
    mov r9d, 0
    mov eax, 9
    syscall
    cmp rax, rbx
    jne bad
new_read:
    mov eax, [rbx+8]
    cmp eax, 0
    jne bad
    mov eax, 13
new_add:
    add [rbx+8], eax
    mov eax, [rbx+8]
    cmp eax, 13
    jne bad
neighbor_read:
    mov eax, [rbx+4104]
    cmp eax, 97
    jne bad
    mov rdi, rbx
    mov esi, 8192
    mov eax, 11
    syscall
    cmp eax, 0
    jne bad
    lea rsi, [rip+pass]
    jmp print
#elif defined(SPLIT_PAGE)
    /* Shared pages make a partial write visible to the surviving parent. */
    mov edi, 0
    mov esi, 12288
    mov edx, 3
    mov r10d, 33
    mov r8d, -1
    mov r9d, 0
    mov eax, 9
    syscall
    cmp rax, 0
    jle bad
    mov rbx, rax
    mov dword ptr [rbx+4092], SPLIT_SEED
#ifdef VECTOR_MM
    seed_vector
#endif
    mov eax, 57
    syscall
    cmp eax, 0
    je split_child
    jl bad
    mov r12d, eax
    mov edi, eax
    lea rsi, [rbx+8192]
    mov edx, 0
    mov r10d, 0
    mov eax, 61
    syscall
    cmp eax, r12d
    jne bad
#ifdef VECTOR_MM
    check_parent_vector
#endif
    mov eax, [rbx+8192]
#ifdef READ_ONLY
    cmp eax, 11
    jne bad
    mov eax, [rbx+4092]
    cmp eax, SPLIT_SEED
    jne bad
    mov rax, [rbx+4096]
    cmp rax, 0
#else
    cmp eax, (37 << 8)
    jne bad
    mov eax, [rbx+4092]
#ifdef PLAIN_RMW
    mov r13d, 0x44
#else
    mov r13d, 0xbcdef044
#endif
    cmp eax, r13d
    jne bad
    mov rax, [rbx+4096]
#ifdef VECTOR_MM
    mov r13, 0x1fdb96765432109a
#elif defined(PLAIN_RMW)
    mov r13, 1
#else
    mov r13, 0x765432109a
#endif
    cmp rax, r13
#endif
    jne bad
#ifdef VECTOR_MM
    mov rax, [rbx+4101]
#ifdef READ_ONLY
    cmp rax, 0
#else
    mov r13, 0x130eca86421fdb96
    cmp rax, r13
#endif
    jne bad
#endif
    mov rdi, rbx
    mov esi, 12288
    mov eax, 11
    syscall
    cmp eax, 0
    jne bad
    lea rsi, [rip+pass]
    jmp print
split_child:
#ifdef READ_ONLY
    lea rdi, [rbx+4096]
    mov esi, 4096
    mov edx, 1
    mov eax, 10
    syscall
    cmp eax, 0
    jne bad
#endif
    /* Warm the first writable page before the split store. */
    mov dword ptr [rbx+4092], SPLIT_SEED
    lea rbx, [rbx+4093]
#ifdef VECTOR_MM
vector_add:
    paddd xmm15, xmm15
split_store:
    movdqu [rbx], xmm15
split_load:
    movdqu xmm1, [rbx]
    check_vector
#else
#ifdef PLAIN_RMW
    /* 0x00ffffff + 1 carries across the page boundary. INC must preserve CF. */
    mov eax, 1
    cmp eax, 2
split_store:
    inc qword ptr [rbx]
    jae bad
    cmp eax, 1
    jne bad
split_load:
    mov rcx, [rbx]
    mov eax, 0x1000000
#elif defined(ATOMIC_RMW)
    mov rax, (0x765432109abcdef0 - 0x112233)
split_store:
    lock xadd [rbx], rax
split_load:
    mov rcx, [rbx]
    cmp rax, 0x112233
    jne bad
    mov rax, 0x765432109abcdef0
#else
    mov rax, 0x765432109abcdef0
split_store:
    mov [rbx], rax
split_load:
    mov rcx, [rbx]
#endif
    cmp rcx, rax
    jne bad
#endif
    mov edi, 37
    mov eax, 60
    syscall
    ud2
#elif defined(EXTERNAL_MM)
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
fresh:
#ifdef VECTOR_MM
    movdqu xmm1, [rbx+8]
    movd eax, xmm1
#else
    mov eax, [rbx+8]
#endif
    cmp eax, 0
    jne bad
seed:
    mov dword ptr [rbx+8], 11
    mov eax, [rbx+8]
    cmp eax, 11
    jne bad
    /* Unaligned 64-bit accesses must hit the existing same-page tags. */
    mov r13, 0x765432109abcdef0
wide_store:
    mov [rbx+23], r13
wide_load:
    mov r14, [rbx+23]
    cmp r14, r13
    jne bad
#ifdef VECTOR_MM
    seed_vector
#endif
#ifdef PREFIX_FAULT
    /* Both tags for page one are hot. Replaying this prefix after the
       cold write to page two would increment the counter twice. */
prefix_begin:
    mov r15d, [rbx+40]
    add r15d, 1
prefix_commit:
    mov [rbx+40], r15d
    mov r13d, -1
    add r13d, 1
cold_store:
    mov dword ptr [rbx+4128], 91
    jae bad
    jne bad
    cmp r15d, 1
    jne bad
    mov eax, [rbx+40]
    cmp eax, 1
    jne bad
    mov eax, [rbx+4128]
    cmp eax, 91
    jne bad
#endif
    mov eax, 57
    syscall
    cmp eax, 0
    je mm_child
    jl bad
    mov r12d, eax
    mov edi, eax
    lea rsi, [rbx+4096]
    mov edx, 0
    mov r10d, 0
    mov eax, 61
    syscall
    cmp eax, r12d
    jne bad
#ifdef VECTOR_MM
    check_parent_vector
#endif
    mov eax, [rbx+4096]
#ifdef READ_ONLY
    cmp eax, 11
#else
    cmp eax, (37 << 8)
#endif
    jne bad
parent_read:
    mov eax, [rbx+8]
    cmp eax, 11
    jne bad
    mov rdi, rbx
    mov esi, 8192
    mov eax, 11
    syscall
    cmp eax, 0
    jne bad
    lea rsi, [rip+pass]
    jmp print
mm_child:
    mov eax, [rbx+8]
    cmp eax, 11
    jne bad
#ifdef READ_ONLY
    mov rdi, rbx
    mov esi, 4096
    mov edx, 1
    mov eax, 10
    syscall
    cmp eax, 0
    jne bad
#endif
#ifdef PREFIX_FAULT
    mov r14d, 29
    cmp r15d, 2
#endif
#ifdef VECTOR_MM
vector_add:
    paddd xmm15, xmm15
child_store:
    movdqu [rbx+8], xmm15
vector_load:
    movdqu xmm1, [rbx+8]
    check_vector
#else
#ifdef PLAIN_RMW
    /* CMP flags must survive the denied write, even though ADD replaces
       all six arithmetic flags when it eventually commits. */
    mov eax, 62
    cmp eax, 63
child_store:
    add [rbx+8], eax
    jb bad
    cmp eax, 62
    jne bad
#elif defined(ATOMIC_RMW)
    mov ecx, 62
child_store:
    lock xadd [rbx+8], ecx
    je bad
    cmp ecx, 11
    jne bad
    mov edx, 95
hot_swap:
    xchg [rbx+8], edx
    cmp edx, 73
    jne bad
    mov eax, 94
cas_miss:
    lock cmpxchg [rbx+8], edx
    je bad
    cmp eax, 95
    jne bad
cas_hit:
    lock cmpxchg [rbx+8], edx
    jne bad
    cmp eax, 95
    jne bad
#else
child_store:
    mov dword ptr [rbx+8], 73
#endif
#ifdef PREFIX_FAULT
    jae bad
    cmp r14d, 29
    jne bad
#endif
    mov eax, [rbx+8]
    cmp eax, 73
    jne bad
#endif
    mov edi, 37
    mov eax, 60
    syscall
    ud2
#else
#ifdef FORK_FIXTURE
    mov eax, 57
    syscall
    cmp eax, 0
    je child
    jl bad
    mov r12d, eax
    mov edi, eax
    mov esi, 0
    mov edx, 0
    mov r10d, 0
    mov eax, 61
    syscall
    cmp eax, r12d
    jne bad
#endif
    mov r8d, ITERATIONS
    mov r9d, 0
    jmp sum
sum:
    add r9d, r8d
    sub r8d, 1
    jne sum
    cmp r9d, (ITERATIONS * (ITERATIONS + 1) / 2 + WRONG_SUM)
    jne bad
    lea rsi, [rip+pass]
    jmp print
#endif
bad:
    lea rsi, [rip+fail]
print:
    mov edi, 1
    mov edx, 9
    mov eax, 1
    syscall
    cmp eax, 9
    jne failed_write
    mov edi, 0xfee1dead
    mov esi, 0x28121969
    mov edx, 0x4321fedc
    mov r10d, 0
    mov eax, 169
    syscall
failed_write:
    ud2
#ifdef FORK_FIXTURE
child:
    lea rsi, [rip+child_msg]
    mov edi, 1
    mov edx, 10
    mov eax, 1
    syscall
    mov edi, 37
    mov eax, 60
    syscall
    ud2
#endif
.section .rodata
pass: .ascii "CPU_PASS\n"
fail: .ascii "CPU_FAIL\n"
child_msg: .ascii "CPU_CHILD\n"
.section .note.GNU-stack,"",@progbits
