/* SPDX-License-Identifier: MIT */
/* Included by ft_real_bridge.cpp after the handle and output helpers. */
#include FT_LCD_FILTER_H

extern "C" int32_t m2r_set_library_property(
    uint64_t lib_handle, uint32_t selector, uint32_t value) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  FT_Library lib = static_cast<FT_Library>(kwfex_tg_handle_resolve(&g_ft_handles, lib_handle, 1u));
  if (!lib || (selector != 1u && selector != 2u)) return -KWFEX_GVA_ST_PROT;

  const uint64_t generation = g_pending_generation;
  FT_Error error;
  if (selector == 1u) {
    static_assert(sizeof(FT_UInt) == 4u, "FreeType property ABI requires a 32-bit FT_UInt");
    FT_UInt version = static_cast<FT_UInt>(value);
    error = FT_Property_Set(lib, "truetype", "interpreter-version", &version);
  } else {
    /* FT_LcdFilter's enumerators run through 17, so its C++ enum range is
     * 0..31. Reject values outside that range before converting. FreeType
     * validates the filter and reports unsupported configurations itself. */
    if (value > 31u) return static_cast<int32_t>(FT_Err_Invalid_Argument);
    error = FT_Library_SetLcdFilter(lib, static_cast<FT_LcdFilter>(value));
  }
  return generation == g_pending_generation ? static_cast<int32_t>(error) : -KWFEX_GVA_ST_PROT;
}

extern "C" int32_t m2r_get_tt_version(uint64_t lib_handle, uint64_t out_va) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  FT_Library lib = static_cast<FT_Library>(kwfex_tg_handle_resolve(&g_ft_handles, lib_handle, 1u));
  if (!lib || !result_outside_arenas(out_va, 4u)) return -KWFEX_GVA_ST_PROT;

  const uint64_t generation = g_pending_generation;
  int32_t rc = preflight_output(out_va, 4u);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  static_assert(sizeof(FT_UInt) == 4u, "FreeType property ABI requires a 32-bit FT_UInt");
  FT_UInt version = 0u;
  const FT_Error error = FT_Property_Get(lib, "truetype", "interpreter-version", &version);
  if (error) return static_cast<int32_t>(error);
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  const uint8_t bytes[4] = {
    static_cast<uint8_t>(version), static_cast<uint8_t>(version >> 8),
    static_cast<uint8_t>(version >> 16), static_cast<uint8_t>(version >> 24)
  };
  rc = kwfex_tg_write_struct_checked(out_va, bytes, static_cast<int32_t>(sizeof(bytes)));
  if (rc != 0) return rc;
  return generation == g_pending_generation ? 0 : -KWFEX_GVA_ST_PROT;
}
