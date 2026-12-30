# SPDX-License-Identifier: MIT
# Module-local Wasm EH exception tag & __wasm_longjmp (zero JS imports).
# Supports both wasm32 (i32 pointers) and wasm64 (i64 pointers).

  .globl __c_longjmp
  .globl __wasm_longjmp
  .type __wasm_longjmp,@function

#ifdef __wasm64__
  .tagtype __c_longjmp i64
__c_longjmp:
  .functype __kwfex_pack_lj_args (i64, i32) -> (i64)
__wasm_longjmp:
  .functype __wasm_longjmp (i64, i32) -> ()
  local.get 0
  local.get 1
  call __kwfex_pack_lj_args
  throw __c_longjmp
  end_function
#else
  .tagtype __c_longjmp i32
__c_longjmp:
  .functype __kwfex_pack_lj_args (i32, i32) -> (i32)
__wasm_longjmp:
  .functype __wasm_longjmp (i32, i32) -> ()
  local.get 0
  local.get 1
  call __kwfex_pack_lj_args
  throw __c_longjmp
  end_function
#endif
