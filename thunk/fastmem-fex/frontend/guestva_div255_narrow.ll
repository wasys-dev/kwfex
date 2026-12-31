; Exact div-by-255 narrowing pass fixture. The first three dividends are
; provably in [0, 65535]. The i17 case has maximum 131071 and must be kept.
target triple = "wasm64-unknown-unknown"

define i32 @bounded_udiv(i16 %x) {
entry:
  %narrow_input = zext i16 %x to i32
  %q = udiv i32 %narrow_input, 255
  ret i32 %q
}

define i32 @bounded_magic_i64(i16 %x) {
entry:
  %narrow_input = zext i16 %x to i32
  %wide_input = zext i32 %narrow_input to i64
  %product = mul i64 %wide_input, 2155905153
  %shifted = lshr i64 %product, 39
  %q = trunc i64 %shifted to i32
  ret i32 %q
}

define i32 @bounded_magic_i32(i16 %x) {
entry:
  %narrow_input = zext i16 %x to i32
  %product = mul i32 %narrow_input, 32897
  %q = lshr i32 %product, 23
  ret i32 %q
}

define i32 @bounded_wine_channel(i8 %src, i8 %dst) {
entry:
  %src32 = zext i8 %src to i32
  %dst32 = zext i8 %dst to i32
  %src_weighted = mul i32 %src32, 220
  %dst_weighted = mul i32 %dst32, 35
  %sum = add i32 %src_weighted, %dst_weighted
  %biased = add i32 %sum, 127
  %q = udiv i32 %biased, 255
  ret i32 %q
}

define i32 @bounded_src_alpha(i32 %x) {
entry:
  %bounded_input = and i32 %x, 130177
  %q = udiv i32 %bounded_input, 255
  ret i32 %q
}

define i32 @wide_udiv(i17 %x) {
entry:
  %wide_input = zext i17 %x to i32
  %q = udiv i32 %wide_input, 255
  ret i32 %q
}
