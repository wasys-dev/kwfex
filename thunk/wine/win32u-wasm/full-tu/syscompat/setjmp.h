/* SPDX-License-Identifier: MIT */
/*
 * Minimal declaration-only <setjmp.h> shim for Wine's include/wine/unixlib.h
 * when compiling pure-CPU Wine Unix units to wasm32-unknown-unknown without
 * the experimental Wasm Exception Handling / sjlj proposal.
 *
 * ZERO fake implementations: if any compiled code actually calls setjmp() or
 * longjmp(), wasm-ld fails loudly with an undefined symbol error.
 */
#ifndef _WASYS_WASM_COMPAT_SETJMP_H
#define _WASYS_WASM_COMPAT_SETJMP_H

typedef unsigned long long jmp_buf[16];
typedef jmp_buf sigjmp_buf;

int setjmp(jmp_buf env);
_Noreturn void longjmp(jmp_buf env, int val);
int sigsetjmp(sigjmp_buf env, int savesigs);
_Noreturn void siglongjmp(sigjmp_buf env, int val);

#endif /* _WASYS_WASM_COMPAT_SETJMP_H */
