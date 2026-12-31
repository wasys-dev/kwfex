// SPDX-License-Identifier: MIT
// Ordinary C: address-space types mark GuestVA roots; the frontend lowers each
// actual scalar dereference. There are no per-access helper calls in this body.
#include <stddef.h>
#include <stdint.h>

typedef struct GuestNode GuestNode;
typedef GuestNode __attribute__((address_space(1))) *guest_node_ptr;
typedef uint8_t __attribute__((address_space(1))) *guest_byte_ptr;

struct GuestNode {
  guest_node_ptr next;
  int8_t signed_byte;
  uint16_t half;
  uint32_t word;
  uint64_t qword;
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

__attribute__((noinline, visibility("default")))
guest_node_ptr kwfex_guestva_phi(guest_node_ptr left, guest_node_ptr right,
                                 uint32_t choose_right) {
  guest_node_ptr result;
  if (choose_right) {
    private_branch_marker = 1;
    result = right;
  } else {
    private_branch_marker = 2;
    result = left;
  }
  return result;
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

  // The pointer field is loaded from the private container (memory 0), retains
  // the 64-bit AS1 pointer type, then the signed-stride GEP dereferences memory 1.
  guest_byte_ptr pixel = info->bits + info->stride;
  uint8_t pixel_value = *pixel;
  *pixel = (uint8_t)(pixel_value ^ (uint8_t)word_value);
  child->half = (uint16_t)(half_value + (uint16_t)pixel_value);
  scratch[1] = qword_value;

  return scratch[0] + scratch[1] + (uint64_t)(int64_t)signed_value +
         (uint64_t)half_value + (uint64_t)word_value;
}
