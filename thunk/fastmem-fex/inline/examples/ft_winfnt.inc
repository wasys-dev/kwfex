/* SPDX-License-Identifier: MIT */
/* Included by ft_real_bridge.cpp after the handle and output helpers. */
#if defined(__wasm64__)
#include FT_WINFONTS_H

/* Copy named fields only. The destination is zeroed, so ABI padding never
 * carries bytes from FreeType's private structure into the public record. */
template <typename T>
static inline void copy_winfnt_field(uint8_t *dst, size_t offset, const T &field) {
  const uint8_t *src = reinterpret_cast<const uint8_t *>(&field);
  for (size_t i = 0u; i < sizeof(T); ++i) dst[offset + i] = src[i];
}
#endif

extern "C" int32_t m2r_winfnt_header(uint64_t face_handle, uint64_t out_va) {
#if defined(__wasm64__)
  static_assert(sizeof(void *) == 8u && sizeof(long) == 8u &&
      sizeof(FT_WinFNT_HeaderRec) == 208u && offsetof(FT_WinFNT_HeaderRec, flags) == 160u &&
      offsetof(FT_WinFNT_HeaderRec, reserved1) == 176u, "LP64 WinFNT header required");
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || !result_outside_arenas(out_va, sizeof(FT_WinFNT_HeaderRec)))
    return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = kwfex_raw_preflight_write_span(out_va, sizeof(FT_WinFNT_HeaderRec));
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  FT_WinFNT_HeaderRec header = {};
  ++g_pub_ft_calls[16]; /* Count each real call, including a missing service. */
  const FT_Error error = FT_Get_WinFNT_Header(fw->face, &header);
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  if (error) return static_cast<int32_t>(error);

  uint8_t record[sizeof(header)] = {};
#define M2_WINFNT_FIELD(field) copy_winfnt_field(record, offsetof(FT_WinFNT_HeaderRec, field), header.field)
  M2_WINFNT_FIELD(version); M2_WINFNT_FIELD(file_size); M2_WINFNT_FIELD(copyright);
  M2_WINFNT_FIELD(file_type); M2_WINFNT_FIELD(nominal_point_size);
  M2_WINFNT_FIELD(vertical_resolution); M2_WINFNT_FIELD(horizontal_resolution);
  M2_WINFNT_FIELD(ascent); M2_WINFNT_FIELD(internal_leading); M2_WINFNT_FIELD(external_leading);
  M2_WINFNT_FIELD(italic); M2_WINFNT_FIELD(underline); M2_WINFNT_FIELD(strike_out);
  M2_WINFNT_FIELD(weight); M2_WINFNT_FIELD(charset); M2_WINFNT_FIELD(pixel_width);
  M2_WINFNT_FIELD(pixel_height); M2_WINFNT_FIELD(pitch_and_family);
  M2_WINFNT_FIELD(avg_width); M2_WINFNT_FIELD(max_width);
  M2_WINFNT_FIELD(first_char); M2_WINFNT_FIELD(last_char);
  M2_WINFNT_FIELD(default_char); M2_WINFNT_FIELD(break_char); M2_WINFNT_FIELD(bytes_per_row);
  M2_WINFNT_FIELD(device_offset); M2_WINFNT_FIELD(face_name_offset);
  /* bits_pointer is an on-disk 32-bit WinFNT header value, read by the
   * driver as FT_FRAME_ULONG_LE. It is not a FreeType pointer or a grant. */
  M2_WINFNT_FIELD(bits_pointer); M2_WINFNT_FIELD(bits_offset); M2_WINFNT_FIELD(reserved);
  M2_WINFNT_FIELD(flags); M2_WINFNT_FIELD(A_space); M2_WINFNT_FIELD(B_space);
  M2_WINFNT_FIELD(C_space); M2_WINFNT_FIELD(color_table_offset); M2_WINFNT_FIELD(reserved1);
#undef M2_WINFNT_FIELD
  rc = kwfex_tg_write_struct_checked(out_va, record, static_cast<int32_t>(sizeof(record)));
  if (rc != 0) return rc;
  return generation == g_pending_generation ? 0 : -KWFEX_GVA_ST_PROT;
#else
  (void)face_handle; (void)out_va;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}
