/* SPDX-License-Identifier: MIT */
/*
 * Handwritten MIT guest wrapper around VERBATIM FEX thunkgen-generated
 * thunkgen_guest_libz_kwfex.inl. Routes packed args into kwfex #96 transport.
 */
#include "fex_guest_transport_shim.h"
#include "libz_kwfex_api.h"
#include "kwfex_zlib_contract.h"

/* Real FEX thunkgen output (unmodified!). */
#include "thunkgen_guest_libz_kwfex.inl"

static kwfex_zlib_guest_transport_fn g_transport = nullptr;
static void *g_transport_user = nullptr;

void kwfex_guest_invoke_thunk_uncompress(
    const uint8_t sha256[32],
    void *packed_args) {
  auto *p = reinterpret_cast<PackedArguments<int, uint8_t *, uint64_t *, const uint8_t *, uint64_t> *>(packed_args);
  if (!g_transport) {
    /* Fail closed with explicit pre-side-effect fallback indicator (-99 sentinel). */
    p->rv = -99;
    return;
  }
  kwfex_ft_zlib_uncompress_args_v1 args{};
  args.dest_va     = reinterpret_cast<uintptr_t>(p->a0);
  args.dest_len_va = reinterpret_cast<uintptr_t>(p->a1);
  args.source_va   = reinterpret_cast<uintptr_t>(p->a2);
  args.source_len  = p->a3;

  int zlib_rc = -99;
  kwfex_ft_zlib_result_v1 res{};
  const int trc = g_transport(g_transport_user, KWFEX_FT_OP_ZLIB_UNCOMPRESS, sha256, &args, &zlib_rc, &res);
  if (trc == static_cast<int>(KWFEX_FT_OK) && res.committed == 1u &&
      res.magic == KWFEX_FT_OUT_MAGIC && res.op_id == KWFEX_FT_OP_ZLIB_UNCOMPRESS) {
    p->rv = zlib_rc;
  } else if (trc == static_cast<int>(KWFEX_FT_ERR_FALLBACK_UNSUPPORTED)) {
    p->rv = -98; /* explicit pre-side-effect fallback marker for harness */
  } else {
    p->rv = -97; /* fail-closed guest fault / invalid arg */
  }
}

extern "C" __attribute__((visibility("default")))
void kwfex_guest_set_transport(kwfex_zlib_guest_transport_fn fn, void *user) {
  g_transport = fn;
  g_transport_user = user;
}

extern "C" __attribute__((visibility("default")))
const uint8_t *kwfex_guest_thunk_id(void) {
  return kwfex_thunk_hash_libz_kwfex_uncompress.data();
}
