# Minimal FEX `thunkgen` -> GuestVA FastMem Bridge Delta (M1 Wine + M2 FreeType)

Scope: read-only design delta against pinned FEX `ThunkLibs/Generator/thunkgen` @ `77f89219` (`wasys-dev/kwfex#102` and `#105`), targeting `thunk/fastmem-fex/inline/fex_thunkgen_guestva_bridge.h` (**zero modifications to `#102`/`#105`**).

## Already Reusable Unmodified
1. `thunkgen -guest` / `thunkgen -host` output (`.inl`) from `#102`.
2. `#105` `fex_host_wasm_shim.h` compiling **without `-DIS_32BIT_THUNK`** so `guest_layout<T*>` stays 64-bit LP64 (`sizeof == 8`) on `wasm32` **and** aligns directly with `wasm64` LP64 (`sizeof(void*) == sizeof(long) == 8`).
3. `#115` `kwfex_guestva_group_e.h` (`imports=12`, zero extra imports, unmasked `code_flag=1<<63`, `COW_RO=-5`, `-4`/`-7` no fault latch).

## Minimal Codegen Delta Needed for `thunkgen` Host Wrappers
1. **Pointer-parameter policy annotation** (3 classes instead of staging all `T*` via fixed `g_src_buf`/`g_dst_buf`):
   - `private_handle` -> emit `kwfex_tg_handle_alloc` / `kwfex_tg_handle_resolve` / `kwfex_tg_handle_free` (opaque `(gen << 32) | (slot + 1)` handle in `mem0`, never raw `mem0` pointer).
   - `shared_span(len_arg, rw_mode)` -> emit `kwfex_tg_validate_rw{,3}` (1D) or `kwfex_tg_validate_rect_coalesce_{write,rw,rw3}` (2D packed-stride fast-path w/ `-4`/`-7` fallback to per-row/memmove) + `page_slice_*_span` direct backing-memory access (**zero pixel/buffer staging copy**).
   - `shared_struct(lp64_layout)` -> emit `kwfex_tg_read_struct_checked` / `kwfex_tg_write_*_checked` updating fields directly in Linux MM (no dual-copy sync).
2. **String / `.rodata` return policy** (FreeType `FT_Face->family_name`, `style_name`):
   - Replace returning `const char*` (would leak Wasm `mem0` `.rodata` offset!) with `kwfex_tg_publish_cstr_checked` into a caller-authorized Linux-MM slot.
3. **Reverse-callback field policy** (`FT_Generic.finalizer`, custom alloc/IO hooks):
   - Emit `kwfex_tg_check_finalizer_boundary` returning `-KWFEX_GVA_ST_CALLBACK_BOUNDARY (-9)` whenever a guest x86 function pointer is non-NULL so the host transport dispatches back to x86.
4. **Caller-retained buffer policy** (`FT_New_Memory_Face`):
   - Store `kwfex_tg_retained_buf_lp64 { base, size, epoch }` instead of duplicating `file_base` in `mem0`; re-check via `kwfex_tg_validate_retained_buf` at point of use.
5. **M1 Wine `primitive_funcs` target**:
   - Emit 1D/2D `kwfex_tg_validate_rect_coalesce_{write,rw,rw3}` preflight + direct `dib_info->bits` FastMem spans, keeping `dibdrv` internal scratch in `mem0`.
6. **M2 FreeType target**:
   - Walk nested LP64 graphs (`FT_Face -> FT_GlyphSlot -> FT_Bitmap / FT_Outline`) via `kwfex_tg_read_struct_checked` + live TLB span checks on `points`, `tags`, `contours`, and `bitmap.buffer`.
