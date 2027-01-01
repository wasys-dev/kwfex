/* SPDX-License-Identifier: MIT */
/* Included by ft_real_bridge.cpp after the handle and output helpers. */
extern "C" int32_t m2r_library_info(uint64_t lib_handle, uint64_t out_va) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  FT_Library lib = static_cast<FT_Library>(kwfex_tg_handle_resolve(&g_ft_handles, lib_handle, 1u));
  if (!lib || lib != g_ft_lib || !result_outside_arenas(out_va, 16u))
    return -KWFEX_GVA_ST_PROT;

  const uint64_t generation = g_pending_generation;
  int32_t rc = preflight_output(out_va, 16u);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  FT_Int major = 0, minor = 0, patch = 0;
  FT_Library_Version(lib, &major, &minor, &patch);
  const FT_TrueTypeEngineType engine = FT_Get_TrueType_Engine_Type(lib);
  if (major < 0 || minor < 0 || patch < 0 || static_cast<int>(engine) < 0 ||
      generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  /* Publish one checked little-endian record, without touching any face,
   * glyph slot, or pending outline state. */
  const uint32_t values[4] = {
    static_cast<uint32_t>(major), static_cast<uint32_t>(minor),
    static_cast<uint32_t>(patch), static_cast<uint32_t>(engine)
  };
  uint8_t bytes[16];
  for (uint32_t j = 0u; j < 4u; ++j)
    for (uint32_t i = 0u; i < 4u; ++i)
      bytes[j * 4u + i] = static_cast<uint8_t>(values[j] >> (8u * i));
  rc = kwfex_tg_write_struct_checked(out_va, bytes, static_cast<int32_t>(sizeof(bytes)));
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  ++g_pub_ft_calls[15]; /* Count only successful queries. */
  return 0;
}
