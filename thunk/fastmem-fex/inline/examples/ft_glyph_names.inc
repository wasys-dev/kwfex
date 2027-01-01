/* SPDX-License-Identifier: MIT */
/* Included after the private face, arena and checked GuestVA helpers. */
extern "C" int32_t m2r_get_glyph_name(uint64_t face_handle, uint32_t glyph, uint64_t out_va) {
#if defined(__wasm64__)
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || (out_va & 3u) || !result_outside_arenas(out_va, 256u)) return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = preflight_output(out_va, 256u);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  FT_String name[256] = {};
  ++g_pub_ft_calls[18];
  const FT_Error error = FT_Get_Glyph_Name(fw->face, static_cast<FT_UInt>(glyph), name, sizeof(name));
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  if (error) return static_cast<int32_t>(error);
  size_t end = 0u;
  while (end < sizeof(name) && name[end]) ++end;
  if (end == sizeof(name)) return -KWFEX_GVA_ST_PROT;
  for (size_t i = end; i < sizeof(name); ++i) name[i] = 0;
  rc = kwfex_tg_write_struct_checked(out_va, name, static_cast<int32_t>(sizeof(name)));
  if (rc != 0) return rc;
  return generation == g_pending_generation ? 0 : -KWFEX_GVA_ST_PROT;
#else
  (void)face_handle; (void)glyph; (void)out_va;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}

extern "C" int32_t m2r_get_name_index(
    uint64_t face_handle, uint64_t name_va, uint32_t bytes, uint64_t out_va) {
#if defined(__wasm64__)
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || !name_va || (out_va & 3u) || !result_outside_arenas(out_va, 4u)) return -KWFEX_GVA_ST_PROT;
  if (!bytes || bytes > 256u)
    return -KWFEX_GVA_ST_PROT;
  if (name_va > UINT64_MAX - bytes) return -KWFEX_GVA_ST_OVERFLOW;
  if (name_va < out_va + 4u && out_va < name_va + bytes) return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = preflight_output(out_va, 4u);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  FT_String name[256];
  rc = kwfex_tg_read_struct_checked(name_va, name, static_cast<int32_t>(bytes));
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  /* Reject malformed wire strings before entering FreeType. */
  if (name[bytes - 1u] != 0) return -KWFEX_GVA_ST_PROT;
  for (uint32_t i = 0u; i + 1u < bytes; ++i)
    if (!name[i]) return -KWFEX_GVA_ST_PROT;
  ++g_pub_ft_calls[19];
  const FT_UInt glyph = FT_Get_Name_Index(fw->face, name);
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  rc = kwfex_tg_write_u32_checked(out_va, static_cast<uint32_t>(glyph));
  if (rc != 0) return rc;
  return generation == g_pending_generation ? 0 : -KWFEX_GVA_ST_PROT;
#else
  (void)face_handle; (void)name_va; (void)bytes; (void)out_va;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}

extern "C" int32_t m2r_get_char_variant(
    uint64_t face_handle, uint32_t code, uint32_t selector, uint64_t out_va) {
#if defined(__wasm64__)
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || (out_va & 3u) || !result_outside_arenas(out_va, 4u)) return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = preflight_output(out_va, 4u);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  ++g_pub_ft_calls[20];
  const FT_UInt glyph = FT_Face_GetCharVariantIndex(fw->face, static_cast<FT_ULong>(code),
      static_cast<FT_ULong>(selector));
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  rc = kwfex_tg_write_u32_checked(out_va, static_cast<uint32_t>(glyph));
  if (rc != 0) return rc;
  return generation == g_pending_generation ? 0 : -KWFEX_GVA_ST_PROT;
#else
  (void)face_handle; (void)code; (void)selector; (void)out_va;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}
