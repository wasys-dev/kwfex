/* SPDX-License-Identifier: MIT */
/* Static initramfs fixture for the test kernel only. */
.intel_syntax noprefix
.global _start, block_start, block_end
.text
_start:
    mov eax, 39
    syscall
    cmp rax, 1
    jne abort
    mov dword ptr [rip+data], 11
    mov eax, 57
    syscall
    test rax, rax
    jz child
    js bad
    mov r12, rax
    mov rdi, rax
    lea rsi, [rip+status]
    xor edx, edx
    xor r10d, r10d
    mov eax, 61
    syscall
    cmp rax, r12
    jne bad
    cmp dword ptr [rip+status], 0x2500
    jne bad
    cmp dword ptr [rip+data], 11
    jne bad
    lea rsi, [rip+pass]
    jmp print
bad:
    lea rsi, [rip+fail]
print:
    mov edx, 9
    mov edi, 1
    mov eax, 1
    syscall
    mov eax, 169
    mov edi, 0xfee1dead
    mov esi, 0x28121969
    mov edx, 0x4321fedc
    xor r10d, r10d
    syscall
abort:
    ud2
child:
    lea rbx, [rip+data]
    mov eax, 39
    syscall
block_start:
    mov eax, [rbx]
    lea eax, [rax+rax*2+9]
    movd xmm1, eax
    pslld xmm1, SHIFT
    movd eax, xmm1
    mov [rbx], eax
block_end:
    mov edi, 43
    cmp eax, (42 << SHIFT)
    jne done
    cmp dword ptr [rip+data], (42 << SHIFT)
    jne done
    lea rcx, [rip+data]
    cmp rbx, rcx
    jne done
    movdqu [rip+readback], xmm1
    cmp dword ptr [rip+readback], (42 << SHIFT)
    jne done
    mov edi, 37
done:
    mov eax, 60
    syscall
    ud2
pass: .ascii "WFX_PASS\n"
fail: .ascii "WFX_FAIL\n"
.data
.balign 4096
data: .long 0
.balign 4096
status: .long 0
.balign 16
readback: .zero 16
.section .note.GNU-stack,"",@progbits
