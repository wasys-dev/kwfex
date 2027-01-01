; Range-proven unsigned u16 chain narrowing. The bounded byte products and
; div255 add/shift chain fit exactly in u16; the full i16-domain product stays i32.
target triple = "wasm64-unknown-unknown"

define i32 @bounded_byte_product(i8 %a, i8 %b) {
entry:
  %a32 = zext i8 %a to i32
  %b32 = zext i8 %b to i32
  %product = mul i32 %a32, %b32
  ret i32 %product
}

define i32 @bounded_masked_product(i32 %value, i8 %factor) {
entry:
  %channel = and i32 %value, 255
  %factor32 = zext i8 %factor to i32
  %product = mul i32 %channel, %factor32
  ret i32 %product
}

define i32 @wide_u16_product(i16 %a, i16 %b) {
entry:
  %a32 = zext i16 %a to i32
  %b32 = zext i16 %b to i32
  %product = mul i32 %a32, %b32
  ret i32 %product
}

define i32 @wide_u16_add(i16 %x) {
entry:
  %x32 = zext i16 %x to i32
  %wide_add = add i32 %x32, 1
  ret i32 %wide_add
}

define i32 @bounded_channel_div255_chain(i8 %src, i8 %dst) {
entry:
  %src32 = zext i8 %src to i32
  %dst32 = zext i8 %dst to i32
  %src_weighted = mul i32 %src32, 220
  %dst_weighted = mul i32 %dst32, 35
  %sum = add i32 %src_weighted, %dst_weighted
  %biased = add i32 %sum, 127
  %t = add i32 %biased, 1
  %s = lshr i32 %t, 8
  %u = add i32 %t, %s
  %q = lshr i32 %u, 8
  ret i32 %q
}

define i32 @bounded_clamp_select(i16 %x) {
entry:
  %x32 = zext i16 %x to i32
  %above_byte = icmp ugt i32 %x32, 255
  %clamped = select i1 %above_byte, i32 255, i32 %x32
  ret i32 %clamped
}

declare i32 @llvm.umin.i32(i32, i32)

define i32 @bounded_umin(i16 %a, i16 %b) {
entry:
  %a32 = zext i16 %a to i32
  %b32 = zext i16 %b to i32
  %minimum = call i32 @llvm.umin.i32(i32 %a32, i32 %b32)
  ret i32 %minimum
}

define i32 @wide_umin(i32 %wide, i16 %narrow) {
entry:
  %narrow32 = zext i16 %narrow to i32
  %minimum = call i32 @llvm.umin.i32(i32 %wide, i32 %narrow32)
  ret i32 %minimum
}
