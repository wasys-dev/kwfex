/* SPDX-License-Identifier: MIT */
/* Included by ft_real_bridge.cpp after the handle and output helpers. */
#if defined(__wasm64__)
#include FT_ADVANCES_H
#endif

extern "C" int32_t m2r_get_advances(uint64_t face_handle, uint32_t start,
                                   uint32_t count, uint32_t flags, uint64_t out_va) {
#if defined(__wasm64__)
  static_assert(sizeof(void *) == 8u && sizeof(long) == 8u && sizeof(FT_Fixed) == 8u &&
      sizeof(FT_Int32) == 4u && sizeof(FT_UInt) == 4u, "LP64 advances ABI required");
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  constexpr uint32_t allowed = 0x200F0A1Bu;
  if (!count || count > 256u || (flags & ~allowed))
    return static_cast<int32_t>(FT_Err_Invalid_Argument);
  const uint32_t bytes = count * static_cast<uint32_t>(sizeof(FT_Fixed));
  if ((out_va & 7u) || !result_outside_arenas(out_va, bytes)) return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = preflight_output(out_va, bytes);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  /* FAST_ONLY forbids FreeType's FT_Load_Glyph fallback, which would change
   * the published slot. Keep all results private until the query succeeds. */
  FT_Fixed advances[256] = {};
  ++g_pub_ft_calls[17];
  const FT_Error error = FT_Get_Advances(fw->face, static_cast<FT_UInt>(start),
      static_cast<FT_UInt>(count), static_cast<FT_Int32>(flags | FT_ADVANCE_FLAG_FAST_ONLY), advances);
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  if (error) return static_cast<int32_t>(error);
  rc = kwfex_tg_write_struct_checked(out_va, advances, static_cast<int32_t>(bytes));
  if (rc != 0) return rc;
  return generation == g_pending_generation ? 0 : -KWFEX_GVA_ST_PROT;
#else
  (void)face_handle; (void)start; (void)count; (void)flags; (void)out_va;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}
