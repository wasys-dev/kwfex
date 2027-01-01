; Range-proven unsigned product narrowing. Byte-domain products are at most
; 255*255 and fit exactly in u16; the i16-domain product must remain i32.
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
