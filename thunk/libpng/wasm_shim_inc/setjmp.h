/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_WASM_SETJMP_H
#define KWFEX_WASM_SETJMP_H
#include <stdint.h>
typedef uint64_t jmp_buf[8];
int setjmp(jmp_buf env) __attribute__((returns_twice));
_Noreturn void longjmp(jmp_buf env, int val);
#endif
