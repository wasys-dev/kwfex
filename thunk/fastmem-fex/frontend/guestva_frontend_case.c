// SPDX-License-Identifier: MIT
// Ordinary C: address-space types mark GuestVA roots; the frontend lowers each
// actual scalar dereference. There are no per-access helper calls in this body.
#include <stddef.h>
#include <stdint.h>

typedef struct GuestNode GuestNode;
typedef GuestNode __attribute__((address_space(1))) *guest_node_ptr;
typedef uint8_t __attribute__((address_space(1))) *guest_byte_ptr;
typedef uint16_t __attribute__((address_space(1))) *guest_u16_ptr;
typedef uint32_t __attribute__((address_space(1))) *guest_u32_ptr;
typedef uint64_t __attribute__((address_space(1))) *guest_u64_ptr;
typedef float __attribute__((address_space(1))) *guest_f32_ptr;
typedef double __attribute__((address_space(1))) *guest_f64_ptr;

struct GuestNode {
  guest_node_ptr next;
  int8_t signed_byte;
  uint16_t half;
  uint32_t word;
  uint64_t qword;
  uint8_t unsigned_byte;
  int16_t signed_half;
  int32_t signed_word;
  int64_t signed_qword;
};

struct PrivateInfo {
  guest_byte_ptr bits;
  int64_t stride;
};

static volatile uint32_t private_branch_marker;

_Static_assert(sizeof(guest_node_ptr) == 8, "GuestVA pointer must remain 64-bit");
_Static_assert(offsetof(struct PrivateInfo, stride) == 8,
               "private container must preserve nested 64-bit GuestVA field layout");

__attribute__((noinline))
static guest_node_ptr next_node(guest_node_ptr node) {
  return node->next;
}

__attribute__((noinline, visibility("default")))
guest_node_ptr kwfex_guestva_select(guest_node_ptr left, guest_node_ptr right,
                                    uint32_t choose_right) {
  return choose_right ? right : left;
}

__attribute__((noinline, optnone, visibility("default")))
guest_node_ptr kwfex_guestva_phi(guest_node_ptr left, guest_node_ptr right,
                                 uint32_t choose_right) {
  private_branch_marker = choose_right ? 1 : 2;
  return choose_right ? right : left;
}

__attribute__((visibility("default")))
uint64_t kwfex_guestva_frontend_case(guest_node_ptr root,
                                     const struct PrivateInfo *info,
                                     uint32_t choose_right) {
  volatile uint64_t scratch[2];
  scratch[0] = (uint64_t)info->stride;

  guest_node_ptr selected = kwfex_guestva_select(root, root->next, choose_right);
  selected = kwfex_guestva_phi(selected, root, choose_right);
  guest_node_ptr child = next_node(selected);
  int8_t signed_value = child->signed_byte;
  uint16_t half_value = child->half;
  uint32_t word_value = child->word;
  uint64_t qword_value = child->qword;
  uint8_t byte_value = child->unsigned_byte;
  int16_t signed_half_value = child->signed_half;
  int32_t signed_word_value = child->signed_word;
  int64_t signed_qword_value = child->signed_qword;

  // The pointer field is loaded from the private container (memory 0), retains
  // the 64-bit AS1 pointer type, then the signed-stride GEP dereferences memory 1.
  guest_byte_ptr pixel = info->bits + info->stride;
  uint8_t pixel_value = *pixel;
  *pixel = (uint8_t)(pixel_value ^ (uint8_t)word_value);
  child->unsigned_byte = (uint8_t)(byte_value + 1u);
  child->half = (uint16_t)(half_value + (uint16_t)pixel_value);
  child->signed_byte = (int8_t)(signed_value - 1);
  child->signed_half = (int16_t)(signed_half_value - 1);
  child->signed_word = signed_word_value - 1;
  child->signed_qword = signed_qword_value - 1;
  scratch[1] = qword_value;

  return scratch[0] + scratch[1] + (uint64_t)(int64_t)signed_value +
         (uint64_t)half_value + (uint64_t)word_value;
}

/* Explicit unaligned scalar access coverage; ordinary C has no helper calls. */
__attribute__((visibility("default")))
uint64_t kwfex_guestva_unaligned_roundtrip(guest_byte_ptr base, uint32_t delta) {
  guest_u16_ptr p16 = (guest_u16_ptr)(base + 1);
  guest_u32_ptr p32 = (guest_u32_ptr)(base + 5);
  guest_u64_ptr p64 = (guest_u64_ptr)(base + 9);
  uint16_t v16 = *p16;
  uint32_t v32 = *p32;
  uint64_t v64 = *p64;
  *p16 = (uint16_t)(v16 + delta);
  *p32 = v32 ^ delta;
  *p64 = v64 + (uint64_t)delta;
  return ((uint64_t)v16 << 48) ^ ((uint64_t)v32 << 16) ^ v64;
}

/* Scalar FP fields are lowered through the same width-specific bit markers. */
__attribute__((visibility("default")))
float kwfex_guestva_load_f32(guest_f32_ptr p) { return p[0]; }

__attribute__((visibility("default")))
double kwfex_guestva_load_f64(guest_f64_ptr p) { return p[0]; }

__attribute__((visibility("default")))
void kwfex_guestva_store_f32(guest_f32_ptr p, float value) { p[0] = value; }

__attribute__((visibility("default")))
void kwfex_guestva_store_f64(guest_f64_ptr p, double value) { p[0] = value; }
