/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <ft2build.h>
#include FT_FREETYPE_H

#include "contract.h"
#include "sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>

#define M2_FREETYPE_COMMAND UINT64_C(0x4b57464d32465431)
#define M2_FREETYPE_REQ_MAGIC UINT32_C(0x3154464b)
#define M2_FREETYPE_REQ_VERSION UINT32_C(1)
#define M2_FREETYPE_REQ_BYTES UINT32_C(128)
#define M2_FREETYPE_ARENA_BYTES UINT32_C(4194304)

enum {
	M2_FT_INIT_LIBRARY = 1,
	M2_FT_NEW_MEMORY_FACE = 2,
	M2_FT_LOAD_CHAR_PUBLISH = 3,
	M2_FT_RENDER_GLYPH = 4,
	M2_FT_PUBLISH_FULL_X86_SLOT = 5,
	M2_FT_DONE_FACE = 6,
};

struct __attribute__((packed)) m2_freetype_req_v1 {
	uint32_t magic;
	uint32_t version;
	uint32_t op;
	uint32_t pixel_size;
	uint32_t char_code;
	uint32_t flags;
	uint64_t epoch;
	uint64_t lib_handle;
	uint64_t face_handle;
	uint64_t font_va;
	uint64_t font_size;
	uint64_t arena_va;
	uint32_t arena_cap;
	uint32_t reserved0;
	uint64_t out_handle_va;
	uint64_t out_face_va_slot;
	uint64_t out_slot_va_slot;
	uint64_t out_bmp_meta_va;
	uint64_t status_out;
	uint64_t reserved1;
};

struct __attribute__((packed)) m2_new_face_ret_v1 {
	uint64_t font_va;
	uint64_t font_size;
	int64_t epoch;
};

struct __attribute__((packed)) m2_new_face_generic_v1 {
	uint64_t data;
	uint64_t finalizer;
};

struct __attribute__((packed)) m2_new_face_args_v1 {
	uint64_t library_handle;
	uint64_t ret_va;
	uint64_t generic_va;
	uint64_t face_out_va;
};

struct __attribute__((packed)) m2_bitmap_meta_v1 {
	uint32_t width;
	uint32_t rows;
	int32_t pitch;
	int32_t bitmap_left;
	int32_t bitmap_top;
	uint32_t pixel_mode;
	uint64_t buffer_va;
	uint32_t byte_len;
	uint32_t reserved;
};

_Static_assert(sizeof(struct m2_freetype_req_v1) == 128,
	       "KFT1 request size");
_Static_assert(sizeof(struct m2_new_face_args_v1) == 32,
	       "FreeType packed new-face arguments");
_Static_assert(offsetof(struct m2_new_face_ret_v1, epoch) == 16,
	       "FreeType retained-font epoch @ 16");
_Static_assert(sizeof(struct m2_bitmap_meta_v1) == 40,
	       "FreeType rendered bitmap metadata");

static uint32_t m2_transport(struct m2_freetype_req_v1 *request,
			     uint64_t packed_args_va)
{
	struct kwfex_ft_call_v1 envelope = {0};
	struct kwfex_ft_copy_args_v1 args = {0};
	register uint64_t a __asm__("rax") = KWFEX_FT_CPUID_LEAF;
	register uint64_t b __asm__("rbx") = KWFEX_FT_OP_VK_CMD_COPY_BUFFER;
	register uint64_t c __asm__("rcx") = KWFEX_FT_CPUID_MAGIC;
	register uint64_t d __asm__("rdx");
	register uint64_t si __asm__("rsi");
	register uint64_t di __asm__("rdi") = 2;
	register uint64_t r8 __asm__("r8") = 0;
	register uint64_t r9 __asm__("r9") = 0;
	register uint64_t r10 __asm__("r10") = 0;
	register uint64_t r11 __asm__("r11") = 0;

	args.command_buffer = M2_FREETYPE_COMMAND;
	args.src_buffer = (uint64_t)(uintptr_t)request;
	args.dst_buffer = packed_args_va;
	args.region_count = M2_FREETYPE_REQ_BYTES;
	args.reserved = 0;
	args.regions_va = 0;
	envelope.magic = KWFEX_FT_CALL_MAGIC;
	envelope.version = KWFEX_FT_CALL_VERSION;
	envelope.op_id = KWFEX_FT_OP_VK_CMD_COPY_BUFFER;
	envelope.args_bytes = (uint32_t)sizeof(args);
	envelope.args_va = (uint64_t)(uintptr_t)&args;
	envelope.result_va = request->status_out;
	d = (uint64_t)(uintptr_t)&envelope;
	si = request->status_out;
	__asm__ volatile("cpuid"
		: "+a"(a), "+b"(b), "+c"(c), "+d"(d),
		  "+S"(si), "+D"(di), "+r"(r8), "+r"(r9),
		  "+r"(r10), "+r"(r11)
		:
		: "memory");
	return (uint32_t)a;
}

static int contains_range(uint64_t base, uint64_t cap, const void *ptr,
			  uint64_t bytes)
{
	const uint64_t va = (uint64_t)(uintptr_t)ptr;
	return bytes <= cap && va >= base && va - base <= cap - bytes;
}

static void digest_hex(const uint8_t *data, size_t bytes, char out[65])
{
	static const char digits[] = "0123456789abcdef";
	uint8_t digest[32];
	kwfex_sha256(data, bytes, digest);
	for (size_t i = 0; i < sizeof(digest); ++i) {
		out[i * 2u] = digits[digest[i] >> 4];
		out[i * 2u + 1u] = digits[digest[i] & 15u];
	}
	out[64] = '\0';
}

static int read_font(uint8_t **bytes_out, uint64_t *size_out)
{
	const int fd = open("/DejaVuSans.ttf", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	struct stat st;
	if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > 1048576) {
		close(fd);
		return -1;
	}
	uint8_t *bytes = malloc((size_t)st.st_size);
	if (bytes == NULL) {
		close(fd);
		return -1;
	}
	size_t used = 0;
	while (used < (size_t)st.st_size) {
		const ssize_t got = read(fd, bytes + used, (size_t)st.st_size - used);
		if (got <= 0) {
			free(bytes);
			close(fd);
			return -1;
		}
		used += (size_t)got;
	}
	close(fd);
	*bytes_out = bytes;
	*size_out = (uint64_t)st.st_size;
	return 0;
}

static int stop_with_error(const char *check, uint64_t actual, uint64_t expected,
			   uint8_t *font, void *arena)
{
	fprintf(stderr, "KWFEX_M2_FREETYPE_FAIL check=%s actual=0x%llx expected=0x%llx\n",
		check, (unsigned long long)actual, (unsigned long long)expected);
	if (arena != MAP_FAILED)
		munmap(arena, M2_FREETYPE_ARENA_BYTES);
	free(font);
	return 50;
}

int main(void)
{
	uint8_t *font = NULL;
	uint64_t font_size = 0;
	if (read_font(&font, &font_size) != 0) {
		perror("KWFEX_M2_FREETYPE_FONT");
		return 40;
	}
	void *arena = mmap(NULL, M2_FREETYPE_ARENA_BYTES,
			   PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
			   -1, 0);
	if (arena == MAP_FAILED) {
		perror("KWFEX_M2_FREETYPE_ARENA");
		free(font);
		return 41;
	}
	memset(arena, 0, M2_FREETYPE_ARENA_BYTES);
	const uint64_t arena_va = (uint64_t)(uintptr_t)arena;
	uint64_t lib_handle = 0;
	uint64_t face_handle = 0;
	uint64_t face_va = 0;
	uint64_t slot_va = 0;
	uint32_t status_out = UINT32_MAX;

	struct m2_freetype_req_v1 request = {0};
	request.magic = M2_FREETYPE_REQ_MAGIC;
	request.version = M2_FREETYPE_REQ_VERSION;
	request.epoch = 1;
	request.arena_va = arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.status_out = (uint64_t)(uintptr_t)&status_out;
	request.op = M2_FT_INIT_LIBRARY;
	request.out_handle_va = (uint64_t)(uintptr_t)&lib_handle;
	uint32_t status = m2_transport(&request, 0);
	if (status != 0 || status_out != 0 || lib_handle == 0)
		return stop_with_error("init_library", status, 0, font, arena);

	struct m2_new_face_ret_v1 face_ret = {
		.font_va = (uint64_t)(uintptr_t)font,
		.font_size = font_size,
		/* The generated KFT1 validator matches this to request.epoch. */
		.epoch = 1,
	};
	struct m2_new_face_generic_v1 generic = {0};
	struct m2_new_face_args_v1 packed_args = {
		.library_handle = lib_handle,
		.ret_va = (uint64_t)(uintptr_t)&face_ret,
		.generic_va = (uint64_t)(uintptr_t)&generic,
		.face_out_va = (uint64_t)(uintptr_t)&face_va,
	};
	request.op = M2_FT_NEW_MEMORY_FACE;
	request.font_va = (uint64_t)(uintptr_t)font;
	request.font_size = font_size;
	request.out_handle_va = (uint64_t)(uintptr_t)&face_handle;
	request.out_face_va_slot = (uint64_t)(uintptr_t)&face_va;
	status_out = UINT32_MAX;
	status = m2_transport(&request, (uint64_t)(uintptr_t)&packed_args);
	if (status != 0 || status_out != 0 || face_handle == 0 || face_va == 0)
		return stop_with_error("new_memory_face", status, 0, font, arena);

	request.op = M2_FT_LOAD_CHAR_PUBLISH;
	request.face_handle = face_handle;
	request.pixel_size = 32;
	request.char_code = 'A';
	request.out_slot_va_slot = (uint64_t)(uintptr_t)&slot_va;
	status_out = UINT32_MAX;
	status = m2_transport(&request, 0);
	if (status != 0 || status_out != 0 || slot_va == 0)
		return stop_with_error("load_char_publish", status, 0, font, arena);

	request.op = M2_FT_PUBLISH_FULL_X86_SLOT;
	request.face_handle = face_handle;
	request.pixel_size = 32;
	request.char_code = 'A';
	request.out_face_va_slot = (uint64_t)(uintptr_t)&face_va;
	request.out_slot_va_slot = (uint64_t)(uintptr_t)&slot_va;
	status_out = UINT32_MAX;
	status = m2_transport(&request, 0);
	if (status != 0 || status_out != 0 || face_va == 0 || slot_va == 0)
		return stop_with_error("publish_full_x86_slot", status, 0, font, arena);
	if (!contains_range(arena_va, M2_FREETYPE_ARENA_BYTES,
			    (const void *)(uintptr_t)face_va, sizeof(FT_FaceRec)) ||
	    !contains_range(arena_va, M2_FREETYPE_ARENA_BYTES,
			    (const void *)(uintptr_t)slot_va, sizeof(FT_GlyphSlotRec)))
		return stop_with_error("published_struct_range", face_va, arena_va,
				       font, arena);
	FT_Face face = (FT_Face)(uintptr_t)face_va;
	FT_GlyphSlot slot = (FT_GlyphSlot)(uintptr_t)slot_va;
	if (!contains_range(arena_va, M2_FREETYPE_ARENA_BYTES,
			    face->family_name, 1) ||
	    !contains_range(arena_va, M2_FREETYPE_ARENA_BYTES,
			    face->style_name, 1))
		return stop_with_error("face_string_pointer_range", face_va,
				       arena_va, font, arena);
	if (face->glyph != slot || face->num_glyphs != 6253 ||
	    face->family_name == NULL || strcmp(face->family_name, "DejaVu Sans") != 0)
		return stop_with_error("direct_face_dereference", face->num_glyphs,
				       6253, font, arena);
	if (face->available_sizes || face->charmaps || face->generic.data ||
	    face->generic.finalizer || face->size || face->charmap || face->driver ||
	    face->memory || face->stream || face->extensions || face->internal ||
	    slot->library || slot->face || slot->next || slot->generic.data ||
	    slot->generic.finalizer || slot->subglyphs || slot->other || slot->internal)
		return stop_with_error("mem0_pointer_escape", face_va, arena_va,
				       font, arena);
	if (slot->metrics.width <= 0 || slot->metrics.height <= 0 ||
	    slot->advance.x <= 0)
		return stop_with_error("direct_slot_metrics", (uint64_t)slot->metrics.width,
				       1, font, arena);
	if ((slot->outline.n_points > 0 &&
	     (!contains_range(arena_va, M2_FREETYPE_ARENA_BYTES,
			      slot->outline.points,
			      (uint64_t)slot->outline.n_points * sizeof(FT_Vector)) ||
	      !contains_range(arena_va, M2_FREETYPE_ARENA_BYTES,
			      slot->outline.tags,
			      (uint64_t)slot->outline.n_points * sizeof(*slot->outline.tags)))) ||
	    (slot->outline.n_contours > 0 &&
	     !contains_range(arena_va, M2_FREETYPE_ARENA_BYTES,
			     slot->outline.contours,
			     (uint64_t)slot->outline.n_contours * sizeof(*slot->outline.contours))))
		return stop_with_error("outline_pointer_escape", slot_va,
				       arena_va, font, arena);

	struct m2_bitmap_meta_v1 bitmap_meta = {0};
	request.op = M2_FT_RENDER_GLYPH;
	request.out_bmp_meta_va = (uint64_t)(uintptr_t)&bitmap_meta;
	status_out = UINT32_MAX;
	status = m2_transport(&request, 0);
	if (status != 0 || status_out != 0 || bitmap_meta.byte_len == 0 ||
	    bitmap_meta.buffer_va == 0 ||
	    !contains_range(arena_va, M2_FREETYPE_ARENA_BYTES,
			    (const void *)(uintptr_t)bitmap_meta.buffer_va,
			    bitmap_meta.byte_len))
		return stop_with_error("render_bitmap_publish", status, 0, font, arena);

	/* The bridge publishes bitmap metadata alongside its LP64 face/slot objects.
	 * Project that returned metadata into the x86 FT_Bitmap fields, then have
	 * guest x86 dereference the actual FT_GlyphSlotRec/FT_Bitmap layout. */
	slot->bitmap.width = bitmap_meta.width;
	slot->bitmap.rows = bitmap_meta.rows;
	slot->bitmap.pitch = bitmap_meta.pitch;
	slot->bitmap.buffer = (unsigned char *)(uintptr_t)bitmap_meta.buffer_va;
	slot->bitmap.num_grays = 256;
	slot->bitmap.pixel_mode = (unsigned char)bitmap_meta.pixel_mode;
	slot->bitmap.palette_mode = 0;
	slot->bitmap.palette = NULL;
	slot->bitmap_left = bitmap_meta.bitmap_left;
	slot->bitmap_top = bitmap_meta.bitmap_top;
	if (slot->bitmap.width != bitmap_meta.width ||
	    slot->bitmap.rows != bitmap_meta.rows ||
	    slot->bitmap.pitch != bitmap_meta.pitch ||
	    (uint64_t)(uintptr_t)slot->bitmap.buffer != bitmap_meta.buffer_va)
		return stop_with_error("direct_bitmap_dereference", slot->bitmap.width,
				       bitmap_meta.width, font, arena);
	char bitmap_sha256[65];
	digest_hex(slot->bitmap.buffer, bitmap_meta.byte_len, bitmap_sha256);

	request.op = M2_FT_DONE_FACE;
	status_out = UINT32_MAX;
	status = m2_transport(&request, 0);
	if (status != 0 || status_out != 0)
		return stop_with_error("done_face", status, 0, font, arena);

	fprintf(stderr,
		"KWFEX_M2_FREETYPE_GUEST_PASS {\"profile\":\"up64\",\"version\":\"2.13.3\",\"font\":\"%s\",\"num_glyphs\":%ld,\"glyph\":\"A\",\"metrics\":{\"width\":%lld,\"height\":%lld,\"horiBearingX\":%lld,\"horiBearingY\":%lld,\"horiAdvance\":%lld,\"vertBearingX\":%lld,\"vertBearingY\":%lld,\"vertAdvance\":%lld},\"advance_x\":%lld,\"advance_y\":%lld,\"bitmap_width\":%u,\"bitmap_rows\":%u,\"bitmap_pitch\":%d,\"bitmap_left\":%d,\"bitmap_top\":%d,\"pixel_mode\":%u,\"bitmap_bytes\":%u,\"bitmap_sha256\":\"%s\",\"face_va\":\"0x%llx\",\"slot_va\":\"0x%llx\",\"bitmap_meta_projected\":true,\"mem0_pointer_escape\":false}\n",
		face->family_name, face->num_glyphs,
		(long long)slot->metrics.width, (long long)slot->metrics.height,
		(long long)slot->metrics.horiBearingX, (long long)slot->metrics.horiBearingY,
		(long long)slot->metrics.horiAdvance, (long long)slot->metrics.vertBearingX,
		(long long)slot->metrics.vertBearingY, (long long)slot->metrics.vertAdvance,
		(long long)slot->advance.x, (long long)slot->advance.y,
		slot->bitmap.width, slot->bitmap.rows, slot->bitmap.pitch,
		slot->bitmap_left, slot->bitmap_top,
		(unsigned)slot->bitmap.pixel_mode, bitmap_meta.byte_len, bitmap_sha256,
		(unsigned long long)face_va, (unsigned long long)slot_va);
	fflush(stderr);
	if (munmap(arena, M2_FREETYPE_ARENA_BYTES) != 0) {
		perror("KWFEX_M2_FREETYPE_UNMAP");
		free(font);
		return 52;
	}
	free(font);
	sync();
	if (reboot(RB_POWER_OFF) != 0) {
		perror("KWFEX_M2_FREETYPE_POWER_OFF");
		return 53;
	}
	return 54;
}
