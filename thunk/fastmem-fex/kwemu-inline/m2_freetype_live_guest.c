/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <ft2build.h>
#include FT_FREETYPE_H
#ifdef M2_FT_FILE_CLIENT
#include FT_ADVANCES_H
#include FT_TRUETYPE_TABLES_H
#include FT_SFNT_NAMES_H
#include FT_OUTLINE_H
#include FT_WINFONTS_H
#endif
#ifdef M2_FT_STREAM
#include FT_SYSTEM_H
#endif

#include "contract.h"
#include "sha256.h"
#include "m2_freetype_x86_load.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if defined(M2_FT_INDEX_CACHE) && (!defined(M2_FT_FILE_CLIENT) || !defined(M2_FT_DSO_UNLOAD))
#error "M2_FT_INDEX_CACHE requires the DSO file client"
#endif
#if defined(M2_FT_INDEX_MEMO) && !defined(M2_FT_INDEX_CACHE)
#error "M2_FT_INDEX_MEMO requires M2_FT_INDEX_CACHE"
#endif
#if defined(M2_FT_INDEX_PROBE) && !defined(M2_FT_INDEX_MEMO)
#error "M2_FT_INDEX_PROBE requires M2_FT_INDEX_MEMO"
#endif
#if defined(M2_FT_INDEX_CATALOG) && M2_FT_INDEX_CATALOG && !defined(M2_FT_INDEX_PROBE)
#error "M2_FT_INDEX_CATALOG requires M2_FT_INDEX_PROBE"
#endif
#if defined(M2_FT_STREAM) && !defined(M2_FT_FILE_CLIENT)
#error "M2_FT_STREAM requires M2_FT_FILE_CLIENT"
#endif
#ifdef M2_FT_DSO_UNLOAD
#include <sched.h>
#include <stdatomic.h>
#include <sys/random.h>
#endif

/* Separate translation unit built against the original FreeType headers. */
extern FT_Error m2_freetype_x86_consumer_load_char(FT_Face face,
						  FT_ULong char_code,
						  FT_Int32 load_flags);

#define M2_FREETYPE_COMMAND UINT64_C(0x4b57464d32465431)
#define M2_FREETYPE_REQ_MAGIC UINT32_C(0x3154464b)
#define M2_FREETYPE_REQ_VERSION UINT32_C(1)
#define M2_FREETYPE_REQ_BYTES UINT32_C(128)
#define M2_FREETYPE_ARENA_BYTES UINT32_C(4194304)
#define M2_FREETYPE_PAGE_BYTES UINT32_C(4096)
#define M2_FREETYPE_MAX_CHARMAPS UINT32_C(64)
#define M2_FREETYPE_MULTI_FIRST UINT32_C(0x21)
#define M2_FREETYPE_MULTI_COUNT UINT32_C(64)
#define M2_FREETYPE_FLAG_READ_ONLY_PROBE UINT32_C(1)
#define M2_FREETYPE_FLAG_CODE_PAGE_PROBE UINT32_C(2)

#ifndef M2_FT_SINGLE_PUBLISH
#define M2_FT_SINGLE_PUBLISH 0
#endif
#if M2_FT_SINGLE_PUBLISH == 1
#define M2_FT_RENDER_CALLS_PER_LOAD 0u
#define M2_FT_THUNK_MODE "single_publish"
#elif M2_FT_SINGLE_PUBLISH == 0
#define M2_FT_RENDER_CALLS_PER_LOAD 1u
#define M2_FT_THUNK_MODE "publish_render"
#else
#error "M2_FT_SINGLE_PUBLISH must be 0 or 1"
#endif

#ifndef M2_FT_BENCH_THUNK
#define M2_FT_BENCH_THUNK 0
#endif
#if M2_FT_BENCH_THUNK == 1
#include "m2_freetype_load_bench.h"
#elif M2_FT_BENCH_THUNK != 0
#error "M2_FT_BENCH_THUNK must be 0 or 1"
#endif

enum {
	M2_FT_INIT_LIBRARY = 1,
	M2_FT_NEW_MEMORY_FACE = 2,
	M2_FT_LOAD_CHAR_PUBLISH = 3,
	M2_FT_RENDER_GLYPH = 4,
	M2_FT_PUBLISH_FULL_X86_SLOT = 5,
	M2_FT_DONE_FACE = 6,
	M2_FT_SET_PIXEL_SIZES = 7,
	M2_FT_GET_CHAR_INDEX = 8,
	M2_FT_LOAD_GLYPH_PUBLISH = 9,
	M2_FT_GET_KERNING = 10,
	M2_FT_DONE_LIBRARY = 11,
	M2_FT_PUBLISH_NEW_FACE = 12,
	M2_FT_RENDER_CHAR = 13,
	M2_FT_LOAD_RENDER_GLYPH = 14,
#ifdef M2_FT_FILE_CLIENT
	M2_FT_SET_CHAR_SIZE = 15,
	M2_FT_SET_TRANSFORM = 16,
	M2_FT_LOAD_OUTLINE_CHAR = 17,
	M2_FT_LOAD_OUTLINE_GLYPH = 18,
	M2_FT_RENDER_OUTLINE = 19,
	M2_FT_CHARMAP_PAGE = 20,
	M2_FT_CHANGE_CHARMAP = 21,
	M2_FT_LOAD_SFNT_TABLE = 22,
	M2_FT_SFNT_TABLE_INFO = 23,
	M2_FT_SFNT_NAME = 24,
	M2_FT_SFNT_TABLES = 25,
	M2_FT_OUTLINE_BITMAP = 26,
	M2_FT_LIBRARY_INFO = 27,
	M2_FT_SET_LIBRARY_PROPERTY = 28,
	M2_FT_GET_TT_VERSION = 29,
	M2_FT_WINFNT_HEADER = 30,
	M2_FT_NEW_MEMORY_FACE_INDEXED = 31,
	M2_FT_GET_ADVANCES = 32,
	M2_FT_GET_GLYPH_NAME = 33,
	M2_FT_GET_NAME_INDEX = 34,
	M2_FT_GET_CHAR_VARIANT_INDEX = 35,
#endif
};

#ifdef M2_FT_FILE_CLIENT
#define M2_FT_MAX_ADVANCES 256u
#endif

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
	uint32_t kerning_mode;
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

/* Generated FT_New_Memory_Face validation reads a complete shared record
 * from packed_args.face_out_va. The returned VA uses a separate 8-byte slot. */
struct __attribute__((packed)) m2_face_min_v1 {
	uint64_t num_glyphs;
	uint64_t glyph_slot;
	uint64_t family_name;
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
_Static_assert(offsetof(struct m2_freetype_req_v1, reserved1) == 120,
	       "KFT1 scope cookie @ 120");
_Static_assert(sizeof(struct m2_new_face_args_v1) == 32,
	       "FreeType packed new-face arguments");
_Static_assert(sizeof(struct m2_face_min_v1) == 24,
	       "FreeType shared new-face record");
_Static_assert(offsetof(struct m2_new_face_ret_v1, epoch) == 16,
	       "FreeType retained-font epoch @ 16");
_Static_assert(sizeof(struct m2_bitmap_meta_v1) == 40,
	       "FreeType rendered bitmap metadata");

#ifdef M2_FT_DSO_UNLOAD
/* A DSO has one scope per load. After fork the child gets a new scope
 * before its first transport; inherited libraries remain owned by the parent.
 * Publish the cookie before the PID, including when several child threads
 * first enter the transport concurrently. */
static int m2_ft_scoped_enabled;
static _Atomic pid_t m2_ft_cookie_pid;
static _Atomic uint64_t m2_ft_cookie;

static uint64_t m2_ft_scope_cookie(int create)
{
	const pid_t pid = getpid();
	pid_t state = atomic_load_explicit(&m2_ft_cookie_pid, memory_order_acquire);
	for (;;) {
		if (state == pid)
			return atomic_load_explicit(&m2_ft_cookie, memory_order_relaxed);
		/* A non-init request must never acquire a new process's scope for
		 * an inherited handle, including after direct clone without atfork. */
		if (!create)
			return 0;
		if (state == -pid) {
			sched_yield();
			state = atomic_load_explicit(&m2_ft_cookie_pid, memory_order_acquire);
			continue;
		}
		if (!atomic_compare_exchange_weak_explicit(&m2_ft_cookie_pid, &state, -pid,
				memory_order_acq_rel, memory_order_acquire))
			continue;

		const uint64_t previous = atomic_load_explicit(&m2_ft_cookie, memory_order_relaxed);
		uint64_t cookie = 0;
		size_t filled = 0;
		int error = 0;
		while (filled < sizeof(cookie)) {
			ssize_t n = getrandom((unsigned char *)&cookie + filled, sizeof(cookie) - filled, 0);
			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0) {
				error = n < 0 ? errno : EIO;
				break;
			}
			filled += (size_t)n;
		}
		/* Never reuse the inherited scope, even if random bytes collide. */
		if ((!cookie || cookie == previous) && !error)
			error = EIO;
		if (error) {
			cookie = 0;
			fprintf(stderr, "KWFEX_M2_FREETYPE_SCOPE_ERROR pid=%ld errno=%d\n", (long)pid, error);
		}
		atomic_store_explicit(&m2_ft_cookie, cookie, memory_order_relaxed);
		atomic_store_explicit(&m2_ft_cookie_pid, pid, memory_order_release);
		return cookie;
	}
}

__attribute__((constructor)) static void m2_ft_scope_init(void)
{
	const char *mode = getenv("KWFEX_FT_SCOPED");
	m2_ft_scoped_enabled = mode && !strcmp(mode, "1");
	if (m2_ft_scoped_enabled)
		(void)m2_ft_scope_cookie(1);
}
#endif

#ifdef M2_FT_FILE_CLIENT
/* Compare spans without forming an overflowing end address. */
static int sfnt_spans_overlap(uintptr_t a, uint64_t an, uintptr_t b, uint64_t bn)
{
	return an && bn && (a <= b ? b - a < an : a - b < bn);
}
#endif

static uint32_t m2_transport(struct m2_freetype_req_v1 *request,
			     uint64_t packed_args_va)
{
	request->reserved1 = 0;
#ifdef M2_FT_DSO_UNLOAD
	if (m2_ft_scoped_enabled) {
		request->reserved1 = m2_ft_scope_cookie(request->op == M2_FT_INIT_LIBRARY);
		if (!request->reserved1)
			return UINT32_MAX;
	}
#endif
	struct kwfex_ft_call_v1 envelope = {0};
	struct kwfex_ft_copy_args_v1 args = {0};
#ifdef M2_FT_FILE_CLIENT
	if (request->op == M2_FT_GET_ADVANCES &&
	    (!request->pixel_size || request->pixel_size > M2_FT_MAX_ADVANCES))
		return UINT32_MAX;
	if (request->op == M2_FT_GET_NAME_INDEX &&
	    (!request->font_va || !request->font_size || request->font_size > 256u))
		return UINT32_MAX;
	if (request->op == M2_FT_LOAD_SFNT_TABLE || request->op == M2_FT_SFNT_TABLE_INFO ||
	    request->op == M2_FT_SFNT_NAME || request->op == M2_FT_SFNT_TABLES ||
	    request->op == M2_FT_OUTLINE_BITMAP || request->op == M2_FT_LIBRARY_INFO ||
	    request->op == M2_FT_GET_TT_VERSION || request->op == M2_FT_WINFNT_HEADER ||
	    request->op == M2_FT_GET_ADVANCES || request->op == M2_FT_GET_GLYPH_NAME ||
	    request->op == M2_FT_GET_NAME_INDEX || request->op == M2_FT_GET_CHAR_VARIANT_INDEX) {
		const uintptr_t out = (uintptr_t)request->out_handle_va;
		const uint64_t size = request->op == M2_FT_OUTLINE_BITMAP ? request->arena_cap :
			request->op == M2_FT_LIBRARY_INFO ? 16u :
			request->op == M2_FT_GET_TT_VERSION ? sizeof(uint32_t) :
			request->op == M2_FT_WINFNT_HEADER ? sizeof(FT_WinFNT_HeaderRec) :
			request->op == M2_FT_GET_ADVANCES ? (uint64_t)request->pixel_size * sizeof(FT_Fixed) :
			request->op == M2_FT_GET_GLYPH_NAME ? 256u :
			(request->op == M2_FT_GET_NAME_INDEX || request->op == M2_FT_GET_CHAR_VARIANT_INDEX) ?
				sizeof(uint32_t) :
			request->op == M2_FT_SFNT_TABLES ? 1808u :
			request->op == M2_FT_SFNT_NAME ?
			(request->pixel_size ? 16u : 16u + 65535u) :
			request->op == M2_FT_SFNT_TABLE_INFO ? 16u :
			(request->font_size ? request->font_size : sizeof(uint64_t));
		if (sfnt_spans_overlap(out, size, (uintptr_t)request, sizeof(*request)) ||
		    sfnt_spans_overlap(out, size, (uintptr_t)&envelope, sizeof(envelope)) ||
		    sfnt_spans_overlap(out, size, (uintptr_t)&args, sizeof(args)) ||
		    sfnt_spans_overlap(out, size, (uintptr_t)request->status_out, sizeof(uint32_t)))
			return UINT32_MAX;
		if (request->op == M2_FT_GET_GLYPH_NAME || request->op == M2_FT_GET_NAME_INDEX ||
		    request->op == M2_FT_GET_CHAR_VARIANT_INDEX) {
			if (!out || out % _Alignof(uint32_t))
				return UINT32_MAX;
			if (request->op == M2_FT_GET_NAME_INDEX) {
				const uintptr_t in = (uintptr_t)request->font_va;
				const uint64_t n = request->font_size;
				if (sfnt_spans_overlap(in, n, out, size) ||
				    sfnt_spans_overlap(in, n, (uintptr_t)request, sizeof(*request)) ||
				    sfnt_spans_overlap(in, n, (uintptr_t)&envelope, sizeof(envelope)) ||
				    sfnt_spans_overlap(in, n, (uintptr_t)&args, sizeof(args)) ||
				    sfnt_spans_overlap(in, n, (uintptr_t)request->status_out, sizeof(uint32_t)))
					return UINT32_MAX;
			}
		}
	}
#endif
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

#ifndef M2_FT_FILE_CLIENT
#if !M2_FT_BENCH_THUNK
static uint64_t monotonic_ns(void)
{
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
		return 0;
	return (uint64_t)now.tv_sec * UINT64_C(1000000000) +
	       (uint64_t)now.tv_nsec;
}
#endif

static int append_bytes(uint8_t *out, size_t cap, size_t *used,
			const void *bytes, size_t length)
{
	if (*used > cap || length > cap - *used)
		return -1;
	if (length != 0)
		memcpy(out + *used, bytes, length);
	*used += length;
	return 0;
}

static int append_u32_le(uint8_t *out, size_t cap, size_t *used, uint32_t value)
{
	uint8_t bytes[4];
	for (unsigned i = 0; i < 4; ++i)
		bytes[i] = (uint8_t)(value >> (i * 8u));
	return append_bytes(out, cap, used, bytes, sizeof(bytes));
}

static int append_i64_le(uint8_t *out, size_t cap, size_t *used, int64_t value)
{
	const uint64_t bits = (uint64_t)value;
	uint8_t bytes[8];
	for (unsigned i = 0; i < 8; ++i)
		bytes[i] = (uint8_t)(bits >> (i * 8u));
	return append_bytes(out, cap, used, bytes, sizeof(bytes));
}

static int append_glyph_record(uint8_t *out, size_t cap, size_t *used,
			       uint32_t code,
			       const struct FT_GlyphSlotRec_ *slot,
			       const uint8_t *bitmap, uint32_t bitmap_bytes)
{
	const int64_t metrics[] = {
		slot->metrics.width, slot->metrics.height,
		slot->metrics.horiBearingX, slot->metrics.horiBearingY,
		slot->metrics.horiAdvance, slot->metrics.vertBearingX,
		slot->metrics.vertBearingY, slot->metrics.vertAdvance,
	};
	if (append_u32_le(out, cap, used, code) != 0)
		return -1;
	for (size_t i = 0; i < sizeof(metrics) / sizeof(metrics[0]); ++i)
		if (append_i64_le(out, cap, used, metrics[i]) != 0)
			return -1;
	if (append_i64_le(out, cap, used, slot->advance.x) != 0 ||
	    append_i64_le(out, cap, used, slot->advance.y) != 0 ||
	    append_u32_le(out, cap, used, slot->bitmap.width) != 0 ||
	    append_u32_le(out, cap, used, slot->bitmap.rows) != 0 ||
	    append_u32_le(out, cap, used, (uint32_t)slot->bitmap.pitch) != 0 ||
	    append_u32_le(out, cap, used, (uint32_t)slot->bitmap_left) != 0 ||
	    append_u32_le(out, cap, used, (uint32_t)slot->bitmap_top) != 0 ||
	    append_u32_le(out, cap, used, slot->bitmap.pixel_mode) != 0 ||
	    append_u32_le(out, cap, used, bitmap_bytes) != 0 ||
	    append_bytes(out, cap, used, bitmap, bitmap_bytes) != 0)
		return -1;
	return 0;
}

#endif

static int valid_published_size(uint64_t arena_va, uint32_t arena_cap,
				const FT_FaceRec *face)
{
	const FT_SizeRec *size = face->size;
	return size && !((uintptr_t)size % _Alignof(FT_SizeRec)) &&
		contains_range(arena_va, arena_cap, size, sizeof(*size)) &&
		size->face == face && !size->generic.data &&
		!size->generic.finalizer && !size->internal;
}

static int valid_published_string(uint64_t arena_va, uint32_t arena_cap,
				  const char *string)
{
	if (!string)
		return 1;
	if (!contains_range(arena_va, arena_cap, string, 1))
		return 0;
	const uint64_t offset = (uint64_t)(uintptr_t)string - arena_va;
	return memchr(string, 0, (size_t)(arena_cap - offset)) != NULL;
}

static int valid_published_charmaps(uint64_t arena_va, uint32_t arena_cap,
				    const FT_FaceRec *face)
{
	if (!face->charmap && !face->charmaps)
		return 1; /* Legacy views do not publish charmaps. */
	if (face->num_charmaps <= 0 || !face->charmaps ||
	    (uintptr_t)face->charmaps % _Alignof(FT_CharMap) ||
	    !contains_range(arena_va, arena_cap, face->charmaps,
			    (uint64_t)face->num_charmaps * sizeof(*face->charmaps)))
		return 0;
	int active_found = !face->charmap;
	for (int i = 0; i < face->num_charmaps; ++i) {
		FT_CharMap map = face->charmaps[i];
		if ((uintptr_t)map % _Alignof(FT_CharMapRec) ||
		    !contains_range(arena_va, arena_cap, map, sizeof(*map)) || map->face != face)
			return 0;
		active_found |= map == face->charmap;
	}
	return active_found;
}

static int validate_published_slot_mode_impl(uint64_t arena_va, uint32_t arena_cap,
				   uint64_t face_va, uint64_t slot_va,
				   const struct m2_bitmap_meta_v1 *meta,
				   int allow_notdef, FT_Render_Mode render_mode,
				   const struct FT_FaceRec_ **face_out,
				   const struct FT_GlyphSlotRec_ **slot_out)
{
	if (meta->byte_len > 0 &&
	    !contains_range(arena_va, arena_cap,
			    (const void *)(uintptr_t)meta->buffer_va,
			    meta->byte_len))
		return -1;
	if (face_va % _Alignof(FT_FaceRec) || slot_va % _Alignof(FT_GlyphSlotRec) ||
	    !contains_range(arena_va, arena_cap,
			    (const void *)(uintptr_t)face_va, sizeof(FT_FaceRec)) ||
	    !contains_range(arena_va, arena_cap,
			    (const void *)(uintptr_t)slot_va, sizeof(FT_GlyphSlotRec)))
		return -1;
	const struct FT_FaceRec_ *face =
		(const struct FT_FaceRec_ *)(uintptr_t)face_va;
	const struct FT_GlyphSlotRec_ *slot = face->glyph;
	if (slot != (const struct FT_GlyphSlotRec_ *)(uintptr_t)slot_va ||
	    face->num_glyphs <= 0 ||
	    !valid_published_string(arena_va, arena_cap, face->family_name) ||
	    !valid_published_string(arena_va, arena_cap, face->style_name) ||
	    face->available_sizes || !valid_published_charmaps(arena_va, arena_cap, face) ||
	    face->generic.data ||
	    face->generic.finalizer || !valid_published_size(arena_va, arena_cap, face) ||
	    face->driver ||
	    face->memory || face->stream || face->extensions || face->internal ||
	    slot->library || slot->face != face || (!allow_notdef && !slot->glyph_index) ||
	    slot->format != FT_GLYPH_FORMAT_BITMAP ||
	    slot->next || slot->generic.data ||
	    slot->generic.finalizer || slot->subglyphs || slot->other || slot->internal ||
	    (slot->outline.n_points > 0 &&
	     (!contains_range(arena_va, arena_cap, slot->outline.points,
			      (uint64_t)slot->outline.n_points * sizeof(FT_Vector)) ||
	      !contains_range(arena_va, arena_cap, slot->outline.tags,
			      (uint64_t)slot->outline.n_points))) ||
	    (slot->outline.n_contours > 0 &&
	     !contains_range(arena_va, arena_cap, slot->outline.contours,
			     (uint64_t)slot->outline.n_contours * sizeof(short))))
		return -1;
	if (slot->bitmap.width != meta->width ||
	    slot->bitmap.rows != meta->rows ||
	    slot->bitmap.pitch != meta->pitch ||
	    (uint64_t)(uintptr_t)slot->bitmap.buffer != meta->buffer_va ||
	    slot->bitmap.num_grays != 256 ||
	    slot->bitmap.pixel_mode != (unsigned char)meta->pixel_mode ||
	    slot->bitmap.palette_mode != 0 || slot->bitmap.palette != NULL ||
	    slot->bitmap_left != meta->bitmap_left ||
	    slot->bitmap_top != meta->bitmap_top)
		return -1;
	const int64_t pitch = slot->bitmap.pitch;
	const uint64_t stride = (uint64_t)(pitch < 0 ? -pitch : pitch);
	const uint64_t bytes = (uint64_t)slot->bitmap.rows * stride;
	if (bytes != meta->byte_len)
		return -1;
	if (render_mode == FT_RENDER_MODE_NORMAL) {
		/* Keep the existing grayscale contract for all original callers. */
		if (slot->bitmap.pixel_mode != FT_PIXEL_MODE_GRAY ||
		    (bytes && (!slot->bitmap.buffer || !slot->bitmap.width || stride < slot->bitmap.width)) ||
		    (!bytes && (slot->bitmap.width || slot->bitmap.rows || pitch)) ||
		    (!bytes && slot->bitmap.buffer &&
		     !contains_range(arena_va, arena_cap, slot->bitmap.buffer, 1)))
			return -1;
	} else if (render_mode == FT_RENDER_MODE_LCD || render_mode == FT_RENDER_MODE_LCD_V) {
		const FT_Bitmap *bitmap = &slot->bitmap;
		const int horizontal = render_mode == FT_RENDER_MODE_LCD;
		const uint64_t padded_width = ((uint64_t)bitmap->width + 3u) & ~UINT64_C(3);
		if (bitmap->pixel_mode != (horizontal ? FT_PIXEL_MODE_LCD : FT_PIXEL_MODE_LCD_V) ||
		    pitch < 0 ||
		    (horizontal ? (bitmap->width % 3u || stride != padded_width) :
				  (bitmap->rows % 3u || stride != bitmap->width)) ||
		    (bytes && (!bitmap->buffer || !bitmap->width || !bitmap->rows)) ||
		    (!bytes && (slot->outline.n_points || slot->outline.n_contours || bitmap->buffer ||
				(horizontal ? bitmap->rows != 0 : bitmap->width != 0))))
			return -1;
	} else {
		return -1;
	}
	*face_out = face;
	*slot_out = slot;
	return 0;
}

#ifndef M2_FT_FILE_CLIENT
static int validate_published_slot_impl(uint64_t arena_va, uint32_t arena_cap,
				   uint64_t face_va, uint64_t slot_va,
				   const struct m2_bitmap_meta_v1 *meta,
				   int allow_notdef,
				   const FT_FaceRec **face_out,
				   const FT_GlyphSlotRec **slot_out)
{
	return validate_published_slot_mode_impl(arena_va, arena_cap, face_va, slot_va,
					 meta, allow_notdef, FT_RENDER_MODE_NORMAL, face_out, slot_out);
}

/* The original 64 glyph and protection witnesses still require a real
 * mapped glyph. The text transport may additionally receive .notdef. */
static int validate_published_slot(uint64_t arena_va, uint32_t arena_cap,
				   uint64_t face_va, uint64_t slot_va,
				   const struct m2_bitmap_meta_v1 *meta,
				   const struct FT_FaceRec_ **face_out,
				   const struct FT_GlyphSlotRec_ **slot_out)
{
	return validate_published_slot_impl(arena_va, arena_cap, face_va, slot_va,
					    meta, 0, face_out, slot_out);
}

/* Independent of the existing canonical glyph bytes and bitmap digest. */
static void print_object_fields(const char *phase, uint32_t code,
				const FT_FaceRec *face, const FT_GlyphSlotRec *slot)
{
	const FT_SizeRec *size = face->size;
	const FT_Size_Metrics *m = &size->metrics;
	fprintf(stderr,
		"KWFEX_M2_FREETYPE_OBJECT_FIELDS {\"phase\":\"%s\",\"code\":%u,"
		"\"face_va\":\"0x%llx\",\"slot_va\":\"0x%llx\",\"slot_face_va\":\"0x%llx\","
		"\"size_va\":\"0x%llx\",\"size_face_va\":\"0x%llx\",\"size_bytes\":%zu,"
		"\"size_private_clear\":%s,"
		"\"face_fields\":{\"num_faces\":%lld,\"face_index\":%lld,\"units_per_EM\":%u,"
		"\"ascender\":%d,\"descender\":%d,\"height\":%d,\"max_advance_width\":%d,"
		"\"underline_position\":%d,\"underline_thickness\":%d,"
		"\"bbox\":{\"xMin\":%lld,\"yMin\":%lld,\"xMax\":%lld,\"yMax\":%lld}},"
		"\"slot_fields\":{\"glyph_index\":%u,\"linear_hori_advance\":%lld,"
		"\"linear_vert_advance\":%lld,\"face_matches\":%s},"
		"\"size_fields\":{\"x_ppem\":%u,\"y_ppem\":%u,\"x_scale\":%lld,"
		"\"y_scale\":%lld,\"ascender\":%lld,\"descender\":%lld,"
		"\"height\":%lld,\"max_advance\":%lld}}\n",
		phase, code, (unsigned long long)(uintptr_t)face,
		(unsigned long long)(uintptr_t)slot,
		(unsigned long long)(uintptr_t)slot->face,
		(unsigned long long)(uintptr_t)size,
		(unsigned long long)(uintptr_t)size->face, sizeof(*size),
		!size->generic.data && !size->generic.finalizer && !size->internal
			? "true" : "false",
		(long long)face->num_faces, (long long)face->face_index,
		(unsigned)face->units_per_EM, (int)face->ascender, (int)face->descender,
		(int)face->height, (int)face->max_advance_width,
		(int)face->underline_position, (int)face->underline_thickness,
		(long long)face->bbox.xMin, (long long)face->bbox.yMin,
		(long long)face->bbox.xMax, (long long)face->bbox.yMax,
		(unsigned)slot->glyph_index, (long long)slot->linearHoriAdvance,
		(long long)slot->linearVertAdvance, slot->face == face ? "true" : "false",
		(unsigned)m->x_ppem, (unsigned)m->y_ppem,
		(long long)m->x_scale, (long long)m->y_scale,
		(long long)m->ascender, (long long)m->descender,
		(long long)m->height, (long long)m->max_advance);
}

/* Read only the producer-published graph. The digest uses the same canonical
 * metrics and bitmap encoding as the 64-glyph native comparison. */
struct m2_dual_glyph {
	uint64_t face_va;
	uint64_t slot_va;
	uint64_t family_va;
	uint64_t style_va;
	uint64_t bitmap_va;
	uint32_t bitmap_bytes;
	char bitmap_sha256[65];
	char canonical_sha256[65];
};

/* FT_Bitmap exposes a pointer and a length, not its allocation capacity.
 * Track the largest published length at each address as an observed lower
 * bound on that storage's capacity. */
struct m2_bitmap_storage {
	uint64_t va;
	uint32_t max_bytes;
	uint32_t last_bytes;
	uint32_t uses;
};

#endif

#ifdef M2_FT_FILE_CLIENT
enum { M2_CHARMAP_PAGE_ENTRIES = 64 };

struct m2_charmap_pair {
	uint32_t code;
	uint32_t index;
};

_Static_assert(sizeof(struct m2_charmap_pair) * M2_CHARMAP_PAGE_ENTRIES == 512,
	       "KFT1 charmap page layout");

#ifdef M2_FT_INDEX_MEMO
#ifdef M2_FT_INDEX_PROBE
enum { M2_INDEX_MEMO_SLOTS = 4096, M2_INDEX_MEMO_PROBES = 16 };
#else
enum { M2_INDEX_MEMO_SETS = 1024, M2_INDEX_MEMO_WAYS = 4 };
#endif
struct m2_index_memo_entry {
	uint32_t key; /* Unicode scalar + 1; zero denotes an empty way. */
	uint32_t index; /* Zero is a cached, successful missing mapping. */
};
struct m2_index_memo {
#ifdef M2_FT_INDEX_PROBE
	struct m2_index_memo_entry entries[M2_INDEX_MEMO_SLOTS];
#else
	struct m2_index_memo_entry sets[M2_INDEX_MEMO_SETS][M2_INDEX_MEMO_WAYS];
#endif
};
_Static_assert(sizeof(struct m2_index_memo) <= 32768, "bounded per-face index memo");
#ifdef M2_FT_INDEX_PROBE
_Static_assert((M2_INDEX_MEMO_SLOTS & (M2_INDEX_MEMO_SLOTS - 1)) == 0 &&
	       (M2_INDEX_MEMO_PROBES & (M2_INDEX_MEMO_PROBES - 1)) == 0 &&
	       M2_INDEX_MEMO_PROBES <= M2_INDEX_MEMO_SLOTS, "bounded index probe");
#endif
#endif

/* The active map is recorded when the face is published. A changed public
 * pointer or record cannot select a different private FreeType charmap. */
struct m2_charmap_page {
	FT_CharMap map;
	FT_CharMap *maps;
	FT_Int num_maps;
	FT_CharMap identities[M2_FREETYPE_MAX_CHARMAPS];
	FT_CharMapRec records[M2_FREETYPE_MAX_CHARMAPS];
#if defined(M2_FT_INDEX_CATALOG) && M2_FT_INDEX_CATALOG
	int records_contiguous;
#endif
	struct m2_charmap_pair pairs[M2_CHARMAP_PAGE_ENTRIES];
	uint32_t after;
	unsigned count;
	int first;
	int terminal;
	int valid;
#ifdef M2_FT_INDEX_CACHE
	/* Sequential lookup history is independent of the enumeration cursor. */
	uint32_t scan_last;
	unsigned scan_run;
#endif
};

struct m2_outline_receipt {
	FT_FaceRec face;
	FT_SizeRec size;
	FT_GlyphSlotRec slot;
	uint8_t *data;
	uint8_t *face_data;
	/* Non-NULL only for an oversized or reentrant one-shot allocation. */
	uint8_t *allocation;
	size_t allocation_bytes;
	size_t points_bytes;
	size_t tags_bytes;
	size_t contours_bytes;
	size_t family_bytes;
	size_t style_bytes;
	size_t charmap_array_bytes;
	int uses_scratch;
	int valid;
};

enum { M2_OUTLINE_SCRATCH_INITIAL = 4096, M2_OUTLINE_SCRATCH_MAX = 65536 };
#endif

/* Sparse scripts often alternate between far-apart glyph indices. Keep
 * isolated values instead of transferring a whole page on every collision.
 * Both policies have the same key, ownership and invalidation rules. */
#if defined(M2_FT_ADVANCE_WINDOW) && defined(M2_FT_ADVANCE_SPARSE)
#error "select a single advance cache policy"
#elif defined(M2_FT_ADVANCE_WINDOW) || defined(M2_FT_ADVANCE_SPARSE)
#define M2_FT_ADVANCE_CACHE 1
#ifdef M2_FT_ADVANCE_SPARSE
enum { M2_ADVANCE_WINDOW_ITEMS = 1, M2_ADVANCE_PAGES = 64 };
#else
enum { M2_ADVANCE_WINDOW_ITEMS = 64, M2_ADVANCE_PAGES = 2 };
#endif
struct m2_advance_page {
	FT_UInt start, count;
	FT_Int32 flags;
	FT_Fixed values[M2_ADVANCE_WINDOW_ITEMS];
};
#endif

/* This context is private to the x86 caller. In particular, the handle is
 * obtained from op 2 and explicitly paired with the published full face. */
struct m2_x86_transport {
	struct m2_freetype_req_v1 base;
	uint32_t *status_out;
	uint64_t handle;
	uint64_t arena_va;
	const FT_FaceRec *face;
	const FT_GlyphSlotRec *slot;
	const FT_SizeRec *size;
	const char *family;
	const char *style;
	FT_Long num_glyphs;
	FT_Library public_library;
	int strict_mapped;
#ifdef M2_FT_FILE_CLIENT
	int transform_failed;
#ifdef M2_FT_ADVANCE_CACHE
	struct m2_advance_page advance_pages[M2_ADVANCE_PAGES];
#endif
	struct m2_outline_receipt outline;
	/* Separate heap storage stays put while a receipt is outstanding, even
	 * when that receipt is moved to the rendering call's local variable. */
	uint8_t *outline_scratch;
	size_t outline_scratch_capacity;
	int outline_scratch_busy;
	int outline_render_active;
	uint8_t *rendering_allocation;
	size_t rendering_allocation_bytes;
	struct m2_charmap_page charmap;
#ifdef M2_FT_STREAM
	FT_Stream guest_stream;
	FT_Byte *stream_bytes;
	FT_ULong stream_size;
#endif
#ifdef M2_FT_INDEX_MEMO
	struct m2_index_memo *index_memo;
#endif
#endif
	struct m2_bitmap_meta_v1 meta;
	uint32_t publish_calls;
	uint32_t render_calls;
	uint32_t size_calls;
	uint32_t index_calls;
	uint32_t index_errors;
	uint32_t glyph_calls;
	uint32_t successful_glyph_calls;
	uint32_t render_char_calls;
	uint32_t render_glyph_calls;
	uint32_t kerning_calls;
	uint32_t kerning_errors;
	uint32_t successful_calls;
	FT_UInt pixel_size;
	const char *last_stage;
	uint32_t last_status;
};

#ifdef M2_FT_ADVANCE_CACHE
/* Invalidate before any request that could partially update the provider. */
static void invalidate_advances(struct m2_x86_transport *ctx)
{
	for (unsigned i = 0; i < M2_ADVANCE_PAGES; ++i)
		ctx->advance_pages[i].count = 0;
}
#endif

#ifdef M2_FT_STREAM
/* The public stream is readable by clients, but its ownership and expected
 * backing are kept separately in the private face context. */
static int m2_ft_valid_stream(const struct m2_x86_transport *ctx)
{
	return ctx->face && ctx->face->stream == ctx->guest_stream &&
		(!ctx->guest_stream || (ctx->guest_stream->base == ctx->stream_bytes &&
		 ctx->guest_stream->size == ctx->stream_size && !ctx->guest_stream->read &&
		 !ctx->guest_stream->close));
}

/* Full publications must clear the producer's private stream pointer. Only
 * restore the Linux stream after validating the complete published view. */
static int m2_ft_restore_stream(const struct m2_x86_transport *ctx)
{
	if (ctx->face->stream)
		return 0;
	((FT_Face)ctx->face)->stream = ctx->guest_stream;
	return 1;
}
#endif

#ifdef M2_FT_DSO_UNLOAD
static int m2_ft_context_owned(const struct m2_x86_transport *ctx);
#endif

#ifdef M2_FT_FILE_CLIENT
static int valid_charmap_identity(const struct m2_x86_transport *ctx);
#ifdef M2_FT_STREAM
static int valid_guest_span(const void *output, uint64_t size, int allow_arena);
#endif
#ifdef M2_FT_INDEX_CACHE
static int m2_ft_index_page(struct m2_x86_transport *ctx, FT_Face face,
			    uint32_t code, FT_UInt *index);
static void m2_ft_index_record(struct m2_x86_transport *ctx, uint32_t code, FT_UInt index);
#ifdef M2_FT_INDEX_MEMO
static int m2_ft_index_memo_lookup(const struct m2_x86_transport *ctx,
				   uint32_t code, FT_UInt *index);
static void m2_ft_index_memo_store(struct m2_x86_transport *ctx, uint32_t code, FT_UInt index);
#endif
#endif

static void release_outline_receipt(struct m2_x86_transport *ctx,
				    struct m2_outline_receipt *receipt)
{
	if (receipt->uses_scratch)
		ctx->outline_scratch_busy = 0;
	if (receipt->allocation)
		free(receipt->allocation);
	*receipt = (struct m2_outline_receipt){0};
}

static void clear_outline_receipt(struct m2_x86_transport *ctx)
{
	release_outline_receipt(ctx, &ctx->outline);
}

/* Capture the complete public records and the actual outline arrays. A
 * receipt is usable once. LCD rendering can also accept transformed points. */
static FT_Error capture_outline_receipt(struct m2_x86_transport *ctx, FT_Int32 load_flags)
{
	const FT_GlyphSlotRec *slot = ctx->slot;
	FT_Render_Mode target = FT_LOAD_TARGET_MODE(load_flags);
	if (target == FT_RENDER_MODE_NORMAL && (load_flags & FT_LOAD_MONOCHROME))
		target = FT_RENDER_MODE_MONO;
	int pixel_mode;
	switch (target) {
	case FT_RENDER_MODE_NORMAL: pixel_mode = FT_PIXEL_MODE_GRAY; break;
	case FT_RENDER_MODE_MONO: pixel_mode = FT_PIXEL_MODE_MONO; break;
	case FT_RENDER_MODE_LCD: pixel_mode = FT_PIXEL_MODE_LCD; break;
	case FT_RENDER_MODE_LCD_V: pixel_mode = FT_PIXEL_MODE_LCD_V; break;
	default: return FT_Err_Invalid_Argument;
	}
	/* FT_Load_Glyph presets bitmap geometry for the load target, even
	 * without rendering. The preset must have no pixel storage. */
	if (slot->format != FT_GLYPH_FORMAT_OUTLINE ||
	    slot->bitmap.buffer || slot->bitmap.palette || slot->control_data || slot->control_len ||
	    slot->bitmap.pixel_mode != pixel_mode || slot->bitmap.num_grays != 256 ||
	    ctx->size->metrics.x_ppem != ctx->pixel_size ||
	    ctx->size->metrics.y_ppem != ctx->pixel_size)
		return FT_Err_Invalid_Slot_Handle;
	const FT_Outline *ol = &slot->outline;
	const uint64_t points = (uint64_t)ol->n_points;
	const uint64_t contours = (uint64_t)ol->n_contours;
	if (points > M2_FREETYPE_ARENA_BYTES / sizeof(FT_Vector) || contours > points ||
	    (points && !contours))
		return FT_Err_Invalid_Outline;
	const size_t pb = (size_t)points * sizeof(FT_Vector);
	const size_t tb = (size_t)points;
	const size_t cb = (size_t)contours * sizeof(short);
	if (pb + tb + cb > M2_FREETYPE_ARENA_BYTES ||
	    (ol->points && ((uintptr_t)ol->points % _Alignof(FT_Vector) ||
	     !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, ol->points, pb ? pb : 1))) ||
	    (!ol->points && pb) ||
	    (ol->tags && !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES,
					 ol->tags, tb ? tb : 1)) || (!ol->tags && tb) ||
	    (ol->contours && ((uintptr_t)ol->contours % _Alignof(short) ||
	     !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, ol->contours, cb ? cb : 1))) ||
	    (!ol->contours && cb))
		return FT_Err_Invalid_Outline;
	uint64_t previous = 0;
	for (uint64_t i = 0; i < contours; ++i) {
		const uint64_t end = (uint64_t)ol->contours[i];
		if (end >= points || (i && end <= previous) || (i + 1 == contours && end != points - 1))
			return FT_Err_Invalid_Outline;
		previous = end;
	}
	const FT_FaceRec *face = ctx->face;
	if (!valid_published_string(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face->family_name) ||
	    !valid_published_string(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face->style_name) ||
	    !valid_published_charmaps(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face))
		return FT_Err_Invalid_Face_Handle;
	const size_t fb = face->family_name ? strlen(face->family_name) + 1 : 0;
	const size_t sb = face->style_name ? strlen(face->style_name) + 1 : 0;
	const size_t cm = face->charmaps ? (size_t)face->num_charmaps * sizeof(*face->charmaps) : 0;
	const size_t cr = face->charmaps ? (size_t)face->num_charmaps * sizeof(FT_CharMapRec) : 0;
	/* Every component is bounded by the validated arena, except the map
	 * records, whose count is bounded by the validated pointer array. */
	const uint64_t total64 = (uint64_t)pb + tb + cb + fb + sb + cm + cr;
#if SIZE_MAX < UINT64_MAX
	if (total64 > SIZE_MAX)
		return FT_Err_Out_Of_Memory;
#endif
	const size_t total = (size_t)total64;
	uint8_t *storage = NULL, *allocation = NULL;
	int uses_scratch = 0;
	if (total && total <= M2_OUTLINE_SCRATCH_MAX && !ctx->outline_scratch_busy) {
		if (total > ctx->outline_scratch_capacity) {
			size_t capacity = ctx->outline_scratch_capacity ? ctx->outline_scratch_capacity :
				M2_OUTLINE_SCRATCH_INITIAL;
			while (capacity < total)
				capacity *= 2;
			uint8_t *grown = realloc(ctx->outline_scratch, capacity);
			if (!grown)
				return FT_Err_Out_Of_Memory;
			ctx->outline_scratch = grown;
			ctx->outline_scratch_capacity = capacity;
		}
		storage = ctx->outline_scratch;
		ctx->outline_scratch_busy = 1;
		uses_scratch = 1;
	} else if (total) {
		storage = allocation = malloc(total);
		if (!storage)
			return FT_Err_Out_Of_Memory;
	}
	uint8_t *copy = pb + tb + cb ? storage : NULL;
	uint8_t *face_copy = fb + sb + cm + cr ? storage + pb + tb + cb : NULL;
	size_t offset = 0;
	if (fb) { memcpy(face_copy + offset, face->family_name, fb); offset += fb; }
	if (sb) { memcpy(face_copy + offset, face->style_name, sb); offset += sb; }
	if (cm) { memcpy(face_copy + offset, face->charmaps, cm); offset += cm; }
	for (size_t i = 0; i < cr / sizeof(FT_CharMapRec); ++i) {
		memcpy(face_copy + offset, face->charmaps[i], sizeof(FT_CharMapRec));
		offset += sizeof(FT_CharMapRec);
	}
	if (pb) memcpy(copy, ol->points, pb);
	if (tb) memcpy(copy + pb, ol->tags, tb);
	if (cb) memcpy(copy + pb + tb, ol->contours, cb);
	struct m2_outline_receipt *r = &ctx->outline;
	memcpy(&r->face, ctx->face, sizeof(r->face));
	memcpy(&r->size, ctx->size, sizeof(r->size));
	memcpy(&r->slot, slot, sizeof(r->slot));
	r->data = copy;
	r->face_data = face_copy;
	r->allocation = allocation;
	r->allocation_bytes = allocation ? total : 0;
	r->uses_scratch = uses_scratch;
	r->points_bytes = pb;
	r->tags_bytes = tb;
	r->contours_bytes = cb;
	r->family_bytes = fb;
	r->style_bytes = sb;
	r->charmap_array_bytes = cm;
	r->valid = 1;
	return 0;
}

static int outline_receipt_data_matches(const struct m2_outline_receipt *r,
					const FT_Outline *ol, int allow_transform)
{
	if (r->points_bytes && allow_transform) {
		/* FT_Outline_Transform changes only the 26.6 point coordinates.
		 * Bound both axes before the producer sees the public array. */
		const size_t count = r->points_bytes / sizeof(FT_Vector);
		const FT_Pos limit = (FT_Pos)1 << 22;
		for (size_t i = 0; i < count; ++i)
			if (ol->points[i].x < -limit || ol->points[i].x > limit ||
			    ol->points[i].y < -limit || ol->points[i].y > limit)
				return 0;
	} else if (r->points_bytes && memcmp(r->data, ol->points, r->points_bytes))
		return 0;
	return (!r->tags_bytes || !memcmp(r->data + r->points_bytes, ol->tags, r->tags_bytes)) &&
		(!r->contours_bytes || !memcmp(r->data + r->points_bytes + r->tags_bytes,
					       ol->contours, r->contours_bytes));
}

static int outline_receipt_face_data_matches(const struct m2_outline_receipt *r,
					     const FT_FaceRec *face)
{
	size_t offset = 0;
	if (r->family_bytes && memcmp(r->face_data + offset, face->family_name, r->family_bytes))
		return 0;
	offset += r->family_bytes;
	if (r->style_bytes && memcmp(r->face_data + offset, face->style_name, r->style_bytes))
		return 0;
	offset += r->style_bytes;
	if (r->charmap_array_bytes && memcmp(r->face_data + offset, face->charmaps,
					     r->charmap_array_bytes))
		return 0;
	offset += r->charmap_array_bytes;
	for (size_t i = 0; i < r->charmap_array_bytes / sizeof(*face->charmaps); ++i) {
		if (memcmp(r->face_data + offset, face->charmaps[i], sizeof(FT_CharMapRec)))
			return 0;
		offset += sizeof(FT_CharMapRec);
	}
	return 1;
}

static int outline_receipt_matches(const struct m2_x86_transport *ctx, int allow_transform)
{
	const struct m2_outline_receipt *r = &ctx->outline;
	if (!r->valid || memcmp(&r->face, ctx->face, sizeof(r->face)) ||
	    memcmp(&r->size, ctx->size, sizeof(r->size)) ||
	    memcmp(&r->slot, ctx->slot, sizeof(r->slot)) ||
	    !outline_receipt_face_data_matches(r, ctx->face))
		return 0;
	return outline_receipt_data_matches(r, &ctx->slot->outline, allow_transform);
}

/* Rendering may change only the bitmap, its position and the slot format.
 * The producer clears private pointers; the Linux stream is restored later. */
static int rendered_outline_matches(const struct m2_x86_transport *ctx,
				    const struct m2_outline_receipt *r)
{
	FT_FaceRec face;
	FT_GlyphSlotRec slot;
	memcpy(&face, &r->face, sizeof(face));
	memcpy(&slot, &r->slot, sizeof(slot));
	face.stream = NULL;
	slot.library = NULL;
	slot.format = ctx->slot->format;
	memcpy(&slot.bitmap, &ctx->slot->bitmap, sizeof(slot.bitmap));
	slot.bitmap_left = ctx->slot->bitmap_left;
	slot.bitmap_top = ctx->slot->bitmap_top;
	return !memcmp(&face, ctx->face, sizeof(face)) &&
		!memcmp(&r->size, ctx->size, sizeof(r->size)) &&
		!memcmp(&slot, ctx->slot, sizeof(slot)) &&
		outline_receipt_face_data_matches(r, ctx->face) &&
		outline_receipt_data_matches(r, &ctx->slot->outline, 0);
}
#endif

#if M2_FT_BENCH_THUNK
/* Hash the pointed-to glyph data as well as checking the public records.
 * Kerning and character lookup must leave the current glyph untouched. */
static int glyph_data_digest(const struct m2_x86_transport *ctx,
			     const FT_GlyphSlotRec *slot, uint8_t digest[4][32])
{
	const int64_t pitch = slot->bitmap.pitch;
	const uint64_t stride = (uint64_t)(pitch < 0 ? -pitch : pitch);
	const void *data[] = {slot->bitmap.buffer, slot->outline.points,
			      slot->outline.tags, slot->outline.contours};
	const uint64_t lengths[] = {
		(uint64_t)slot->bitmap.rows * stride,
		(uint64_t)slot->outline.n_points * sizeof(FT_Vector),
		(uint64_t)slot->outline.n_points,
		(uint64_t)slot->outline.n_contours * sizeof(short),
	};
	memset(digest, 0, 4u * 32u);
	for (unsigned i = 0; i < 4; ++i) {
		if (!lengths[i])
			continue;
		if (!contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, data[i], lengths[i]))
			return -1;
		kwfex_sha256(data[i], (size_t)lengths[i], digest[i]);
	}
	return 0;
}
#endif

static FT_Error m2_x86_transport_kerning(void *opaque, FT_Face face,
					 FT_UInt left, FT_UInt right,
					 FT_UInt mode, FT_Vector *kerning)
{
	struct m2_x86_transport *ctx = opaque;
#ifdef M2_FT_DSO_UNLOAD
	if (!m2_ft_context_owned(ctx))
		return FT_Err_Invalid_Face_Handle;
#endif
	if (!kerning || face != ctx->face || face->glyph != ctx->slot ||
	    face->size != ctx->size || !valid_published_size(ctx->arena_va,
						    M2_FREETYPE_ARENA_BYTES, face) ||
	    ctx->size->metrics.x_ppem != ctx->pixel_size ||
	    ctx->size->metrics.y_ppem != ctx->pixel_size || face->num_glyphs <= 0 ||
	    left >= (FT_ULong)face->num_glyphs || right >= (FT_ULong)face->num_glyphs ||
	    mode > 2u) {
		++ctx->kerning_errors;
		return FT_Err_Invalid_Argument;
	}
	FT_Vector result = {INT64_MIN, INT64_MIN};
	struct m2_freetype_req_v1 request = {0};
	request.magic = ctx->base.magic;
	request.version = ctx->base.version;
	request.epoch = ctx->base.epoch;
	request.op = M2_FT_GET_KERNING;
	request.char_code = left;
	request.pixel_size = right;
	request.kerning_mode = mode;
	request.face_handle = ctx->handle;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_handle_va = (uint64_t)(uintptr_t)&result;
	request.status_out = (uint64_t)(uintptr_t)ctx->status_out;
	*ctx->status_out = UINT32_MAX;
	ctx->last_stage = "get_kerning";
	++ctx->kerning_calls;
	uint32_t status = m2_transport(&request, 0);
	ctx->last_status = status ? status : *ctx->status_out;
	if (ctx->last_status || result.x == INT64_MIN || result.y == INT64_MIN) {
		++ctx->kerning_errors;
		return FT_Err_Invalid_Argument;
	}
	*kerning = result;
	ctx->last_stage = "complete_kerning";
	return 0;
}

static FT_Error m2_x86_transport_get_char_index(void *opaque, FT_Face face,
					       FT_ULong char_code, FT_UInt *index_out)
{
	struct m2_x86_transport *ctx = opaque;
#ifdef M2_FT_DSO_UNLOAD
	if (!m2_ft_context_owned(ctx))
		return FT_Err_Invalid_Face_Handle;
#endif
#ifdef M2_FT_FILE_CLIENT
#ifdef M2_FT_STREAM
	if (ctx->public_library && !m2_ft_valid_stream(ctx)) {
		++ctx->index_errors;
		return FT_Err_Invalid_Face_Handle;
	}
#endif
	if (ctx->public_library && !valid_charmap_identity(ctx)) {
#ifdef M2_FT_INDEX_CACHE
		ctx->charmap.scan_run = 0;
#endif
		++ctx->index_errors;
		return FT_Err_Invalid_CharMap_Handle;
	}
#endif
	if (!index_out || !face || face != ctx->face || face->glyph != ctx->slot ||
	    face->size != ctx->size || !valid_published_size(ctx->arena_va,
						    M2_FREETYPE_ARENA_BYTES, face) ||
	    ctx->size->metrics.x_ppem != ctx->pixel_size ||
	    ctx->size->metrics.y_ppem != ctx->pixel_size || char_code > UINT32_MAX ||
	    face->num_glyphs <= 0) {
#ifdef M2_FT_INDEX_CACHE
		ctx->charmap.scan_run = 0;
#endif
		++ctx->index_errors;
		return FT_Err_Invalid_Argument;
	}
#ifdef M2_FT_INDEX_CACHE
	if (ctx->public_library) {
		FT_UInt cached = 0;
		int found = 0;
#ifdef M2_FT_INDEX_MEMO
		found = m2_ft_index_memo_lookup(ctx, (uint32_t)char_code, &cached);
#endif
		if (!found) {
			found = m2_ft_index_page(ctx, face, (uint32_t)char_code, &cached);
#ifdef M2_FT_INDEX_MEMO
			if (found > 0)
				m2_ft_index_memo_store(ctx, (uint32_t)char_code, cached);
#endif
		}
		if (found < 0) {
			ctx->charmap.scan_run = 0;
			++ctx->index_errors;
			return FT_Err_Invalid_Character_Code;
		}
		if (found) {
			m2_ft_index_record(ctx, (uint32_t)char_code, cached);
			*index_out = cached;
			ctx->last_stage = "complete_index";
			return 0;
		}
	}
#endif
	/* Zero is a valid missing mapping. A separate 64-bit output and status
	 * distinguish it from a failed request. */
	uint64_t index = UINT64_MAX;
	struct m2_freetype_req_v1 request = {0};
	request.magic = ctx->base.magic;
	request.version = ctx->base.version;
	request.epoch = ctx->base.epoch;
	request.op = M2_FT_GET_CHAR_INDEX;
	request.face_handle = ctx->handle;
	request.char_code = (uint32_t)char_code;
	request.out_handle_va = (uint64_t)(uintptr_t)&index;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.status_out = (uint64_t)(uintptr_t)ctx->status_out;
	*ctx->status_out = UINT32_MAX;
	ctx->last_stage = "get_char_index";
	++ctx->index_calls;
	uint32_t status = m2_transport(&request, 0);
	ctx->last_status = status ? status : *ctx->status_out;
	if (ctx->last_status || face->num_glyphs <= 0 ||
	    index >= (uint64_t)face->num_glyphs || index > UINT32_MAX) {
#ifdef M2_FT_INDEX_CACHE
		ctx->charmap.scan_run = 0;
#endif
		++ctx->index_errors;
		return FT_Err_Invalid_Character_Code;
	}
#ifdef M2_FT_INDEX_CACHE
	if (ctx->public_library) {
#ifdef M2_FT_INDEX_MEMO
		m2_ft_index_memo_store(ctx, (uint32_t)char_code, (FT_UInt)index);
#endif
		m2_ft_index_record(ctx, (uint32_t)char_code, (FT_UInt)index);
	}
#endif
	*index_out = (FT_UInt)index;
	ctx->last_stage = "complete_index";
	return 0;
}

static FT_Error m2_x86_transport_set_size(void *opaque, FT_Face face,
					  FT_UInt pixel_size)
{
	struct m2_x86_transport *ctx = opaque;
#ifdef M2_FT_DSO_UNLOAD
	if (!m2_ft_context_owned(ctx))
		return FT_Err_Invalid_Face_Handle;
#endif
#ifdef M2_FT_FILE_CLIENT
#ifdef M2_FT_ADVANCE_CACHE
	invalidate_advances(ctx);
#endif
	clear_outline_receipt(ctx);
#endif
#ifdef M2_FT_STREAM
	if (!m2_ft_valid_stream(ctx))
		return FT_Err_Invalid_Face_Handle;
#endif
	if (face != ctx->face || face->glyph != ctx->slot || face->size != ctx->size ||
	    !valid_published_size(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face))
		return FT_Err_Invalid_Face_Handle;

	/* Op 7 may change only the size record. Check the existing public
	 * face, slot and bitmap without writing to any published object. */
	FT_FaceRec face_before;
	FT_GlyphSlotRec slot_before;
	FT_SizeRec size_before;
	memcpy(&face_before, face, sizeof(face_before));
	memcpy(&slot_before, ctx->slot, sizeof(slot_before));
	memcpy(&size_before, ctx->size, sizeof(size_before));
	const FT_Bitmap *bitmap = &ctx->slot->bitmap;
	const int64_t pitch = bitmap->pitch;
	const uint64_t stride = (uint64_t)(pitch < 0 ? -pitch : pitch);
	/* Loading an outline presets bitmap geometry for a future render.
	 * Until that render the slot owns no pixels to snapshot. The complete
	 * slot, including its preset geometry, is still checked below. */
	const int preset = ctx->slot->format == FT_GLYPH_FORMAT_OUTLINE && !bitmap->buffer;
	const uint64_t bytes = preset ? 0 : (uint64_t)bitmap->rows * stride;
	char bitmap_before[65], bitmap_after[65];
	if (bytes > UINT32_MAX ||
	    (bytes && !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES,
				      bitmap->buffer, bytes)))
		return FT_Err_Invalid_Slot_Handle;
	if (bytes)
		digest_hex(bitmap->buffer, (size_t)bytes, bitmap_before);

	struct m2_freetype_req_v1 request = {0};
	request.magic = ctx->base.magic;
	request.version = ctx->base.version;
	request.epoch = ctx->base.epoch;
	request.op = M2_FT_SET_PIXEL_SIZES;
	request.face_handle = ctx->handle;
	request.pixel_size = pixel_size;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.status_out = (uint64_t)(uintptr_t)ctx->status_out;
	*ctx->status_out = UINT32_MAX;
	ctx->last_stage = "set_size";
	++ctx->size_calls;
	uint32_t status = m2_transport(&request, 0);
	ctx->last_status = status ? status : *ctx->status_out;
	ctx->last_stage = "size_view";
	if (bytes)
		digest_hex(slot_before.bitmap.buffer, (size_t)bytes, bitmap_after);
	if (memcmp(&face_before, face, sizeof(face_before)) ||
	    memcmp(&slot_before, ctx->slot, sizeof(slot_before)) ||
	    (bytes && strcmp(bitmap_before, bitmap_after)) ||
	    (ctx->last_status && memcmp(&size_before, ctx->size, sizeof(size_before))))
		return FT_Err_Invalid_Face_Handle;
	if (ctx->last_status)
		return FT_Err_Invalid_Pixel_Size;
	if (!valid_published_size(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face) ||
	    ctx->size->metrics.x_ppem != pixel_size ||
	    ctx->size->metrics.y_ppem != pixel_size)
		return FT_Err_Invalid_Pixel_Size;
	ctx->pixel_size = pixel_size;
	ctx->last_stage = "complete_size";
	return 0;
}

static FT_Error m2_x86_transport_load_impl(void *opaque, FT_Face face,
					  FT_ULong value, int by_index, FT_Int32 load_flags)
{
	struct m2_x86_transport *ctx = opaque;
#ifdef M2_FT_DSO_UNLOAD
	if (!m2_ft_context_owned(ctx))
		return FT_Err_Invalid_Face_Handle;
#endif
#ifdef M2_FT_FILE_CLIENT
	clear_outline_receipt(ctx);
#ifdef M2_FT_STREAM
	if (ctx->public_library && !m2_ft_valid_stream(ctx))
		return FT_Err_Invalid_Face_Handle;
#endif
	if (ctx->public_library && !valid_charmap_identity(ctx))
		return FT_Err_Invalid_CharMap_Handle;
	const int outline_only = m2_ft_outline_flags(load_flags);
	const int lcd_render = m2_ft_lcd_render_flags(load_flags);
	const int flagged_render = lcd_render || m2_ft_gray_render_flags(load_flags);
	if ((outline_only || flagged_render) && !ctx->public_library)
		return FT_Err_Invalid_Argument;
	if (ctx->transform_failed) {
		ctx->last_stage = "transform_failed";
		return FT_Err_Invalid_Slot_Handle;
	}
#else
	const int outline_only = 0;
	const int lcd_render = 0;
	const int flagged_render = 0;
#endif
	const int render_only = load_flags == (FT_Int32)FT_LOAD_RENDER || flagged_render;
	if (!render_only && !outline_only && load_flags != M2_X86_FT_LOAD_FLAGS)
		return FT_Err_Invalid_Argument;
	if (face != ctx->face || face->size != ctx->size ||
	    !valid_published_size(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face) ||
	    ctx->size->metrics.x_ppem != ctx->pixel_size ||
	    ctx->size->metrics.y_ppem != ctx->pixel_size)
		return FT_Err_Invalid_Face_Handle;
	/* The legacy witness uses Unicode scalars. Standard faces may use other
	 * charmaps, so forward their full 32-bit character codes unchanged. */
	if (by_index && (face->num_glyphs <= 0 || value >= (FT_ULong)face->num_glyphs))
		return FT_Err_Invalid_Glyph_Index;
	if (!by_index && (value > UINT32_MAX ||
	    (ctx->strict_mapped && (value > 0x10ffffUL || (value >= 0xd800UL && value <= 0xdfffUL)))))
		return FT_Err_Invalid_Character_Code;

	struct m2_freetype_req_v1 request = ctx->base;
	uint64_t face_va = 0, slot_va = 0;
#ifdef M2_FT_FILE_CLIENT
	if (outline_only)
		request.op = by_index ? M2_FT_LOAD_OUTLINE_GLYPH : M2_FT_LOAD_OUTLINE_CHAR;
	else
#endif
	request.op = render_only ? (by_index ? M2_FT_LOAD_RENDER_GLYPH : M2_FT_RENDER_CHAR) :
		(by_index ? M2_FT_LOAD_GLYPH_PUBLISH : M2_FT_PUBLISH_FULL_X86_SLOT);
	request.flags = 0;
	request.kerning_mode = 0;
#ifdef M2_FT_FILE_CLIENT
	if (outline_only || flagged_render)
		request.kerning_mode = (uint32_t)load_flags;
#endif
	request.face_handle = ctx->handle;
	request.pixel_size = ctx->pixel_size;
	request.char_code = (uint32_t)value;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_face_va_slot = (uint64_t)(uintptr_t)&face_va;
	request.out_slot_va_slot = (uint64_t)(uintptr_t)&slot_va;
	request.out_bmp_meta_va = 0;
	request.status_out = (uint64_t)(uintptr_t)ctx->status_out;
	*ctx->status_out = UINT32_MAX;
	ctx->last_stage = outline_only ? "load_outline" :
		render_only ? (by_index ? "render_glyph" : "render_char") :
		(by_index ? "load_glyph" : "publish");
	if (outline_only) {
		/* Outline loads have their own one-use receipt. */
	} else if (render_only && by_index)
		++ctx->render_glyph_calls;
	else if (render_only)
		++ctx->render_char_calls;
	else if (by_index)
		++ctx->glyph_calls;
	else
		++ctx->publish_calls;
	uint32_t status = m2_transport(&request, 0);
	ctx->last_status = status ? status : *ctx->status_out;
	if (ctx->last_status)
		return FT_Err_Invalid_Slot_Handle;

	/* The returned addresses must match the previously validated public graph. */
	ctx->last_stage = "published_view";
	if (face_va != (uint64_t)(uintptr_t)ctx->face ||
	    slot_va != (uint64_t)(uintptr_t)ctx->slot ||
	    !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES,
			    ctx->face, sizeof(*ctx->face)) ||
	    !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES,
			    ctx->slot, sizeof(*ctx->slot)) ||
	    face->glyph != ctx->slot || face->num_glyphs <= 0 || face->num_glyphs != ctx->num_glyphs ||
	    face->family_name != ctx->family || face->style_name != ctx->style ||
	    !valid_published_string(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face->family_name) ||
	    !valid_published_string(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face->style_name) ||
	    face->available_sizes || !valid_published_charmaps(ctx->arena_va,
							    M2_FREETYPE_ARENA_BYTES, face) ||
	    face->generic.data ||
	    face->generic.finalizer || face->size != ctx->size ||
	    !valid_published_size(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face) ||
	    face->driver || face->memory || face->stream ||
	    face->extensions || face->internal || ctx->slot->library ||
	    ctx->slot->face != face || ctx->slot->next || ctx->slot->generic.data ||
	    ctx->slot->generic.finalizer || ctx->slot->subglyphs || ctx->slot->other ||
	    ctx->slot->internal)
		return FT_Err_Invalid_Slot_Handle;

#ifdef M2_FT_FILE_CLIENT
	if (outline_only) {
		if ((by_index && ctx->slot->glyph_index != value) ||
		    ctx->slot->format != FT_GLYPH_FORMAT_OUTLINE)
			return FT_Err_Invalid_Slot_Handle;
#ifdef M2_FT_STREAM
		if (!m2_ft_restore_stream(ctx))
			return FT_Err_Invalid_Face_Handle;
#endif
		((FT_GlyphSlot)ctx->slot)->library = ctx->public_library;
		FT_Error error = capture_outline_receipt(ctx, load_flags);
		if (error)
			return error;
		ctx->last_stage = "complete_outline";
		return 0;
	}
#endif
	/* Ops 9, 13 and 14 are single publications. Only op 5 retains the
	 * optional comparison mode that also exercises op 4. */
	if (render_only || by_index || M2_FT_SINGLE_PUBLISH) {
		/* Derive private metadata without writing to the public graph. */
		ctx->last_stage = "published_bitmap";
		const FT_Bitmap *bitmap = &ctx->slot->bitmap;
		const int64_t pitch = bitmap->pitch;
		const uint64_t stride = (uint64_t)(pitch < 0 ? -pitch : pitch);
		const uint64_t bytes = (uint64_t)bitmap->rows * stride;
		const int empty = bitmap->width == 0 && bitmap->rows == 0 && pitch == 0;
		if (ctx->slot->format != FT_GLYPH_FORMAT_BITMAP ||
		    (!lcd_render && (bitmap->pixel_mode != FT_PIXEL_MODE_GRAY || bitmap->num_grays != 256 ||
		     (!empty && (!bitmap->width || !bitmap->rows || stride < bitmap->width ||
				  !bitmap->buffer || !bytes)))) || bytes > UINT32_MAX ||
		    (bytes && !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, bitmap->buffer, bytes)) ||
		    (!bytes && bitmap->buffer &&
		     !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, bitmap->buffer, 1)))
			return FT_Err_Cannot_Render_Glyph;
		ctx->meta = (struct m2_bitmap_meta_v1){
			.width = bitmap->width, .rows = bitmap->rows, .pitch = bitmap->pitch,
			.bitmap_left = ctx->slot->bitmap_left, .bitmap_top = ctx->slot->bitmap_top,
			.pixel_mode = bitmap->pixel_mode,
			.buffer_va = (uint64_t)(uintptr_t)bitmap->buffer, .byte_len = (uint32_t)bytes,
		};
	} else {
		/* The comparison mode retains the checked op 4 publication. */
		ctx->meta = (struct m2_bitmap_meta_v1){0};
		request.op = M2_FT_RENDER_GLYPH;
		request.out_bmp_meta_va = (uint64_t)(uintptr_t)&ctx->meta;
		*ctx->status_out = UINT32_MAX;
		ctx->last_stage = "render";
		++ctx->render_calls;
		status = m2_transport(&request, 0);
		ctx->last_status = status ? status : *ctx->status_out;
		if (ctx->last_status)
			return FT_Err_Cannot_Render_Glyph;
	}

	const FT_FaceRec *published_face = NULL;
	const FT_GlyphSlotRec *published_slot = NULL;
	ctx->last_stage = "rendered_view";
	const int allow_notdef = by_index || !ctx->strict_mapped || value < M2_FREETYPE_MULTI_FIRST ||
		value >= M2_FREETYPE_MULTI_FIRST + M2_FREETYPE_MULTI_COUNT;
	FT_Render_Mode render_mode = FT_RENDER_MODE_NORMAL;
#ifdef M2_FT_FILE_CLIENT
	if (lcd_render)
		render_mode = FT_LOAD_TARGET_MODE(load_flags);
#endif
	if (validate_published_slot_mode_impl(ctx->arena_va, M2_FREETYPE_ARENA_BYTES,
					      face_va, slot_va, &ctx->meta, allow_notdef, render_mode,
					      &published_face, &published_slot) != 0 ||
	    published_face != ctx->face || published_slot != ctx->slot ||
	    (by_index && published_slot->glyph_index != value) ||
	    published_face->size != ctx->size || published_face->family_name != ctx->family ||
	    published_face->style_name != ctx->style ||
	    ctx->size->metrics.x_ppem != ctx->pixel_size ||
	    ctx->size->metrics.y_ppem != ctx->pixel_size)
		return FT_Err_Invalid_Slot_Handle;
#ifdef M2_FT_STREAM
	if (!m2_ft_restore_stream(ctx))
		return FT_Err_Invalid_Face_Handle;
#endif
	/* The producer clears private pointers. Restore only the guest's
	 * opaque library identity after validating the complete publication. */
	if (ctx->public_library)
		((FT_GlyphSlot)ctx->slot)->library = ctx->public_library;
	ctx->last_stage = "complete";
	if (render_only)
		return 0;
	if (by_index)
		++ctx->successful_glyph_calls;
	else
		++ctx->successful_calls;
	return 0;
}

static FT_Error m2_x86_transport_load_render(void *opaque, FT_Face face,
					   FT_ULong char_code, FT_Int32 load_flags)
{
	return m2_x86_transport_load_impl(opaque, face, char_code, 0, load_flags);
}

static FT_Error m2_x86_transport_load_glyph(void *opaque, FT_Face face,
					   FT_UInt index, FT_Int32 load_flags)
{
	return m2_x86_transport_load_impl(opaque, face, index, 1, load_flags);
}

#if M2_FT_BENCH_THUNK || defined(M2_FT_FILE_CLIENT)
#ifdef M2_FT_FILE_CLIENT
enum { M2_SFNT_NAME_MAX = 65535, M2_SFNT_NAME_HEADER = 16 };

struct m2_sfnt_name_entry {
	FT_SfntName name;
	FT_Byte bytes[];
};

struct m2_sfnt_names {
	struct m2_sfnt_name_entry **entries;
	uintptr_t low;
	uintptr_t high;
	FT_UInt count;
	int count_known;
};

/* Declared members provide the native type and alignment for each public
 * FT_Get_Sfnt_Table result. Their addresses remain stable for the face. */
struct m2_sfnt_tables {
	TT_Header head;
	TT_MaxProfile maxp;
	TT_OS2 os2;
	TT_HoriHeader hhea;
	TT_VertHeader vhea;
	TT_Postscript post;
	TT_PCLT pclt;
	uint32_t present;
	int known;
};
#endif
/* Standard lifecycle adapter. The public face lives in its own Linux arena;
 * the library, handles and binding are private and never published. Calls
 * and lifetime changes are serialized by the caller, as with the bindings. */
struct m2_x86_owned_face {
	struct m2_x86_transport transport;
	struct m2_x86_ft_binding binding;
#ifdef M2_FT_INDEX_MEMO
	/* Allocated with the owned face, never on a caller's stack. */
	struct m2_index_memo index_memo;
#endif
	void *arena;
	uint32_t status;
	uint32_t refs;
	int bound;
#ifdef M2_FT_STREAM
	/* The transport retains ownership independently of this public record. */
	FT_StreamRec stream;
#endif
#ifdef M2_FT_FILE_CLIENT
	uint64_t font_bytes;
	struct m2_sfnt_names names;
	struct m2_sfnt_tables tables;
#endif
	struct m2_x86_owned_face *next;
};

struct m2_x86_library {
	uint64_t handle;
#ifdef M2_FT_DSO_UNLOAD
	pid_t owner_pid;
	uint64_t owner_cookie;
#endif
	struct m2_x86_owned_face *faces;
#ifdef M2_FT_FILE_CLIENT
	uint32_t library_info[4];
	int library_info_known;
#endif
	struct m2_x86_library *next;
};

static struct m2_x86_library *owned_libraries;

static int m2_ft_library_current(const struct m2_x86_library *lib)
{
#ifdef M2_FT_DSO_UNLOAD
	/* A fork child can query cached fields before its first transport. */
	return !m2_ft_scoped_enabled || (lib->owner_pid == getpid() && lib->owner_cookie &&
		lib->owner_cookie == atomic_load_explicit(&m2_ft_cookie, memory_order_acquire));
#else
	(void)lib;
	return 1;
#endif
}

static struct m2_x86_library *find_library(FT_Library library)
{
	for (struct m2_x86_library *it = owned_libraries; it; it = it->next)
		if ((FT_Library)it == library)
			return m2_ft_library_current(it) ? it : NULL;
	return NULL;
}

#ifdef M2_FT_DSO_UNLOAD
static int m2_ft_context_owned(const struct m2_x86_transport *ctx)
{
	return !m2_ft_scoped_enabled || find_library(ctx->public_library) != NULL;
}
#endif

static struct m2_freetype_req_v1 lifecycle_request(uint32_t op, uint32_t *status)
{
	struct m2_freetype_req_v1 request = {0};
	request.magic = M2_FREETYPE_REQ_MAGIC;
	request.version = M2_FREETYPE_REQ_VERSION;
	request.epoch = 1;
	request.op = op;
	request.status_out = (uint64_t)(uintptr_t)status;
	return request;
}

static int32_t lifecycle_call(struct m2_freetype_req_v1 *request, uint64_t args)
{
	uint32_t *status = (uint32_t *)(uintptr_t)request->status_out;
	*status = UINT32_MAX;
	const uint32_t rc = m2_transport(request, args);
	return (int32_t)(rc ? rc : *status);
}

/* Look up the face before dereferencing any caller-provided address. */
static struct m2_x86_owned_face *find_bound_face(FT_Face face, struct m2_x86_library **owner)
{
	if (!face)
		return NULL;
	for (struct m2_x86_library *lib = owned_libraries; lib; lib = lib->next) {
		if (!m2_ft_library_current(lib))
			continue;
		for (struct m2_x86_owned_face *it = lib->faces; it; it = it->next) {
			if (it->bound && it->transport.face == face) {
				if (owner)
					*owner = lib;
				return it;
			}
		}
	}
	return NULL;
}

#ifdef M2_FT_FILE_CLIENT
_Static_assert(sizeof(FT_F26Dot6) == 8 && sizeof(FT_Fixed) == 8 &&
	       sizeof(FT_Pos) == 8, "file client requires the LP64 FreeType ABI");

static struct m2_x86_owned_face *find_file_client_face(FT_Face face)
{
	return find_bound_face(face, NULL);
}

/* Called at the start of the standard load entry points, including when their
 * local argument validation will reject the request. */
void m2_ft_file_invalidate_outline(FT_Face face)
{
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (owned)
		clear_outline_receipt(&owned->transport);
}

static struct m2_x86_owned_face *find_file_client_slot(FT_GlyphSlot slot)
{
	for (struct m2_x86_library *lib = owned_libraries; lib; lib = lib->next) {
		if (!m2_ft_library_current(lib))
			continue;
		for (struct m2_x86_owned_face *it = lib->faces; it; it = it->next)
			if (it->bound && it->transport.slot == slot)
				return it;
	}
	return NULL;
}

static int valid_file_client_face(const struct m2_x86_owned_face *owned)
{
	const struct m2_x86_transport *ctx = &owned->transport;
	const FT_Face face = owned->binding.face;
	return face && face == ctx->face && face->glyph == ctx->slot &&
		face->size == ctx->size && ctx->slot && ctx->slot->face == face &&
#ifdef M2_FT_STREAM
		m2_ft_valid_stream(ctx) &&
#endif
		ctx->slot->library == ctx->public_library && ctx->size == owned->binding.size &&
		valid_published_size(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face) &&
		owned->binding.pixel_size == ctx->pixel_size &&
		ctx->size->metrics.x_ppem == ctx->pixel_size &&
		ctx->size->metrics.y_ppem == ctx->pixel_size;
}

/* The catalog is captured before exposing the face. Never dereference a
 * caller's map pointer or interpret a changed record as a native charmap. */
static int valid_charmap_catalog(const struct m2_x86_transport *ctx)
{
	const FT_FaceRec *face = ctx->face;
	const struct m2_charmap_page *page = &ctx->charmap;
	if (face->num_glyphs != ctx->num_glyphs || face->charmaps != page->maps ||
	    face->num_charmaps != page->num_maps || page->num_maps < 0 ||
	    page->num_maps > (FT_Int)M2_FREETYPE_MAX_CHARMAPS)
		return 0;
#if defined(M2_FT_INDEX_CATALOG) && M2_FT_INDEX_CATALOG
	if (page->records_contiguous) {
		const uint64_t pointer_bytes = (uint64_t)page->num_maps * sizeof(page->identities[0]);
		const uint64_t record_bytes = (uint64_t)page->num_maps * sizeof(page->records[0]);
		if (!page->num_maps || !page->maps ||
		    !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, page->maps, pointer_bytes) ||
		    !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, page->identities[0], record_bytes))
			return 0;
		/* First compare every public pointer against the validated snapshot.
		 * Only the saved pointers can be used to access the records. */
		if (memcmp(page->maps, page->identities, (size_t)pointer_bytes) ||
		    memcmp(page->identities[0], page->records, (size_t)record_bytes))
			return 0;
		/* A change can temporarily select another valid map before the
		 * private active map is updated. Validate that case by identity. */
		if (face->charmap && face->charmap != page->map) {
			for (FT_Int i = 0; i < page->num_maps; ++i)
				if (face->charmap == page->identities[i])
					return 1;
			return 0;
		}
		return 1;
	}
#endif
	if (!valid_published_charmaps(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face))
		return 0;
	for (FT_Int i = 0; i < page->num_maps; ++i)
		if (face->charmaps[i] != page->identities[i] ||
		    memcmp(page->identities[i], &page->records[i], sizeof(FT_CharMapRec)))
			return 0;
	return 1;
}

static int charmap_index(const struct m2_charmap_page *page, FT_CharMap map)
{
	for (FT_Int i = 0; i < page->num_maps; ++i)
		if (page->identities[i] == map)
			return i;
	return -1;
}

static int valid_charmap_identity(const struct m2_x86_transport *ctx)
{
	return ctx->face->charmap == ctx->charmap.map && valid_charmap_catalog(ctx);
}

/* The output parameter must not overwrite any live published object. */
static int valid_char_index_output(const FT_UInt *index)
{
	if (!index)
		return 1;
	const uintptr_t address = (uintptr_t)index;
	if (address % _Alignof(FT_UInt))
		return 0;
#ifdef M2_FT_STREAM
	return valid_guest_span(index, sizeof(*index), 0);
#else
	for (struct m2_x86_library *lib = owned_libraries; lib; lib = lib->next) {
		for (struct m2_x86_owned_face *it = lib->faces; it; it = it->next) {
			const uintptr_t base = (uintptr_t)it->arena;
			if (address >= base ? address - base < M2_FREETYPE_ARENA_BYTES :
			    base - address < sizeof(*index))
				return 0;
		}
	}
	return 1;
#endif
}

/* A page covers First, or Next(after) for every after at or above its
 * starting point. A full page has an unknown tail; a zero index ends it. */
static int fetch_charmap_page(struct m2_x86_owned_face *owned, uint32_t after, int first)
{
	struct m2_x86_transport *ctx = &owned->transport;
	struct m2_charmap_page *page = &ctx->charmap;
	struct m2_charmap_pair pairs[M2_CHARMAP_PAGE_ENTRIES];
	memset(pairs, 0xff, sizeof(pairs));
	page->valid = 0;
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_CHARMAP_PAGE, &owned->status);
	request.face_handle = ctx->handle;
	request.pixel_size = first ? 1u : 0u;
	request.char_code = after;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_handle_va = (uint64_t)(uintptr_t)pairs;
	if (lifecycle_call(&request, 0) || !valid_charmap_identity(ctx))
		return 0;
	unsigned count = 0;
	uint32_t previous = after;
	int terminal = 0;
	for (unsigned i = 0; i < M2_CHARMAP_PAGE_ENTRIES; ++i) {
		const uint32_t code = pairs[i].code, index = pairs[i].index;
		if (!index) {
			if (code)
				return 0;
			terminal = 1;
			continue;
		}
		if (terminal || ((!first || i) && code <= previous) || ctx->num_glyphs <= 0 ||
		    (FT_ULong)index >= (FT_ULong)ctx->num_glyphs)
			return 0;
		previous = code;
		++count;
	}
	memcpy(page->pairs, pairs, sizeof(pairs));
	page->after = after;
	page->first = first;
	page->count = count;
	page->terminal = terminal;
	page->valid = 1;
	return 1;
}

#ifdef M2_FT_INDEX_CACHE
static int m2_ft_unicode_code(const struct m2_x86_transport *ctx, uint32_t code)
{
	const struct m2_charmap_page *page = &ctx->charmap;
	const int map = charmap_index(page, page->map);
	return map >= 0 && page->records[map].encoding == FT_ENCODING_UNICODE &&
		code <= 0x10ffffu && !(code >= 0xd800u && code <= 0xdfffu);
}

#ifdef M2_FT_INDEX_MEMO
/* Mix all code bits before selecting a set, so nearby codes and codes
 * separated by powers of two do not systematically evict each other. */
static uint32_t m2_ft_index_hash(uint32_t key)
{
	key ^= key >> 16;
	key *= UINT32_C(0x7feb352d);
	key ^= key >> 15;
	key *= UINT32_C(0x846ca68b);
	return key ^ (key >> 16);
}

/* Called only after the normal owner, face, size and charmap validation.
 * Keys and results are private to this face and cleared on a map change. */
static int m2_ft_index_memo_lookup(const struct m2_x86_transport *ctx,
				   uint32_t code, FT_UInt *index)
{
	if (!ctx->index_memo || !m2_ft_unicode_code(ctx, code))
		return 0;
	const uint32_t key = code + 1u;
	const uint32_t hash = m2_ft_index_hash(key);
	const struct m2_index_memo_entry *entry = NULL;
#ifdef M2_FT_INDEX_PROBE
	const uint32_t start = hash & (M2_INDEX_MEMO_SLOTS - 1u);
	/* Entries are never deleted individually. An empty slot therefore ends
	 * the probe; replacement only occurs in a fully occupied window. */
	for (unsigned i = 0; i < M2_INDEX_MEMO_PROBES; ++i) {
		const struct m2_index_memo_entry *candidate =
			&ctx->index_memo->entries[(start + i) & (M2_INDEX_MEMO_SLOTS - 1u)];
		if (!candidate->key)
			break;
		if (candidate->key == key) {
			entry = candidate;
			break;
		}
	}
#else
	const struct m2_index_memo_entry *set =
		ctx->index_memo->sets[hash & (M2_INDEX_MEMO_SETS - 1u)];
	for (unsigned i = 0; i < M2_INDEX_MEMO_WAYS; ++i)
		if (set[i].key == key) {
			entry = &set[i];
			break;
		}
#endif
	if (!entry)
		return 0;
	if (ctx->num_glyphs <= 0 || entry->index >= (FT_ULong)ctx->num_glyphs)
		return -1;
	*index = (FT_UInt)entry->index;
	return 1;
}

static void m2_ft_index_memo_store(struct m2_x86_transport *ctx, uint32_t code, FT_UInt index)
{
	if (!ctx->index_memo || !m2_ft_unicode_code(ctx, code) || ctx->num_glyphs <= 0 ||
	    (FT_ULong)index >= (FT_ULong)ctx->num_glyphs)
		return;
	const uint32_t key = code + 1u;
	const uint32_t hash = m2_ft_index_hash(key);
	struct m2_index_memo_entry *target = NULL;
#ifdef M2_FT_INDEX_PROBE
	const uint32_t start = hash & (M2_INDEX_MEMO_SLOTS - 1u);
	for (unsigned i = 0; i < M2_INDEX_MEMO_PROBES; ++i) {
		struct m2_index_memo_entry *candidate =
			&ctx->index_memo->entries[(start + i) & (M2_INDEX_MEMO_SLOTS - 1u)];
		if (!candidate->key || candidate->key == key) {
			target = candidate;
			break;
		}
	}
	if (!target) {
		const uint32_t victim = (hash >> 12) & (M2_INDEX_MEMO_PROBES - 1u);
		target = &ctx->index_memo->entries[(start + victim) & (M2_INDEX_MEMO_SLOTS - 1u)];
	}
#else
	struct m2_index_memo_entry *set = ctx->index_memo->sets[hash & (M2_INDEX_MEMO_SETS - 1u)];
	for (unsigned i = 0; i < M2_INDEX_MEMO_WAYS; ++i) {
		if (set[i].key == key) {
			target = &set[i];
			break;
		}
		if (!set[i].key && !target)
			target = &set[i];
	}
	if (!target)
		target = &set[(hash >> 10) & (M2_INDEX_MEMO_WAYS - 1u)];
#endif
	target->index = index;
	target->key = key;
}
#endif

/* A non-first page covers only (after, last]. A terminal page also
 * proves absence above last. Gaps inside the covered range are missing
 * glyphs, including a gap before the first returned pair. */
static int m2_ft_page_lookup(const struct m2_x86_transport *ctx, uint32_t code,
			     FT_UInt *index)
{
	const struct m2_charmap_page *page = &ctx->charmap;
	if (!page->valid)
		return 0;
	if (page->count > M2_CHARMAP_PAGE_ENTRIES || (page->first && page->after))
		return -1;
	if (!page->first && code <= page->after)
		return 0;
	unsigned lo = 0, hi = page->count;
	while (lo < hi) {
		const unsigned mid = lo + (hi - lo) / 2;
		if (page->pairs[mid].code < code)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo == page->count) {
		if (!page->terminal)
			return 0;
		*index = 0;
		return 1;
	}
	const uint32_t result = page->pairs[lo].code == code ? page->pairs[lo].index : 0;
	if (ctx->num_glyphs <= 0 || result >= (FT_ULong)ctx->num_glyphs)
		return -1;
	*index = (FT_UInt)result;
	return 1;
}

/* The previous mapped requests establish a sequential scan. A miss on the
 * third consecutive code can fetch the next page. Sparse/unmapped requests
 * break the scan; an attempted page fetch never falls back to a scalar call. */
static int m2_ft_index_page(struct m2_x86_transport *ctx, FT_Face face,
			    uint32_t code, FT_UInt *index)
{
	if (!m2_ft_unicode_code(ctx, code))
		return 0;
	/* The binding, process and active charmap were already checked by
	 * the caller. Only a refill needs the owning face's status slot. */
	int found = m2_ft_page_lookup(ctx, code, index);
	if (found)
		return found;
	struct m2_charmap_page *page = &ctx->charmap;
	if (code && page->scan_run >= 2 && page->scan_last != UINT32_MAX &&
	    code == page->scan_last + 1u) {
		struct m2_x86_owned_face *owned = find_file_client_face(face);
		if (!owned || &owned->transport != ctx || owned->binding.context != ctx ||
		    owned->binding.face != face)
			return -1;
		ctx->last_stage = "prefetch_char_index";
		if (!fetch_charmap_page(owned, code - 1u, 0))
			return -1;
		found = m2_ft_page_lookup(ctx, code, index);
		return found ? found : -1;
	}
	return 0;
}

static void m2_ft_index_record(struct m2_x86_transport *ctx, uint32_t code, FT_UInt index)
{
	struct m2_charmap_page *page = &ctx->charmap;
	if (!code || !index || !m2_ft_unicode_code(ctx, code)) {
		page->scan_run = 0;
		return;
	}
	if (page->scan_run && page->scan_last != UINT32_MAX && code == page->scan_last + 1u) {
		if (page->scan_run < 3)
			++page->scan_run;
	} else
		page->scan_run = 1;
	page->scan_last = code;
}
#endif

static FT_ULong get_charmap_char(FT_Face face, FT_ULong after, int first, FT_UInt *index)
{
	if (!valid_char_index_output(index))
		return 0;
	if (index)
		*index = 0;
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned || !valid_file_client_face(owned))
		return 0;
	struct m2_x86_transport *ctx = &owned->transport;
	struct m2_charmap_page *page = &ctx->charmap;
	if (!valid_charmap_identity(ctx)) {
		page->valid = 0;
		return 0;
	}
	if (!page->map || (!first && after >= UINT32_MAX))
		return 0;
	const uint32_t start = first ? 0u : (uint32_t)after;
	int covered = page->valid && (first ? page->first : (page->first || start >= page->after));
	for (;;) {
		if (covered) {
			for (unsigned i = 0; i < page->count; ++i) {
				if (first || page->pairs[i].code > start) {
					if (index)
						*index = page->pairs[i].index;
					return page->pairs[i].code;
				}
			}
			if (page->terminal)
				return 0;
		}
		if (!fetch_charmap_page(owned, start, first))
			return 0;
		covered = 1;
	}
}

FT_ULong FT_Get_First_Char(FT_Face face, FT_UInt *agindex)
{
	return get_charmap_char(face, 0, 1, agindex);
}

FT_ULong FT_Get_Next_Char(FT_Face face, FT_ULong char_code, FT_UInt *agindex)
{
	return get_charmap_char(face, char_code, 0, agindex);
}

static FT_Error change_charmap(FT_Face face, FT_CharMap target, uint32_t encoding, int select)
{
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned || !valid_file_client_face(owned))
		return FT_Err_Invalid_Face_Handle;
	struct m2_x86_transport *ctx = &owned->transport;
	struct m2_charmap_page *page = &ctx->charmap;
	if (!valid_charmap_identity(ctx))
		return FT_Err_Invalid_CharMap_Handle;
	const int target_index = select ? -1 : charmap_index(page, target);
	if (!select && target_index < 0)
		return FT_Err_Invalid_CharMap_Handle;

#ifdef M2_FT_ADVANCE_CACHE
	invalidate_advances(ctx);
#endif
	/* The producer changes only face->charmap after validating the request.
	 * Preserve the rest of the public view, including any current outline. */
	FT_FaceRec face_before;
	FT_SizeRec size_before;
	FT_GlyphSlotRec slot_before;
	memcpy(&face_before, face, sizeof(face_before));
	memcpy(&size_before, ctx->size, sizeof(size_before));
	memcpy(&slot_before, ctx->slot, sizeof(slot_before));
	const FT_CharMap old_map = page->map;
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_CHANGE_CHARMAP, &owned->status);
	request.face_handle = ctx->handle;
	request.pixel_size = select ? 1u : 0u;
	request.char_code = select ? encoding : (uint32_t)target_index;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	owned->status = UINT32_MAX;
	const uint32_t transport = m2_transport(&request, 0);
	const int32_t status = (int32_t)owned->status;
	if (transport || status < 0)
		return FT_Err_Invalid_Argument;
	if (status)
		return (FT_Error)status;

	const FT_CharMap selected = face->charmap;
	const int selected_index = charmap_index(page, selected);
	if (!selected || selected_index < 0 || !valid_charmap_catalog(ctx) ||
	    (select ? (uint32_t)page->records[selected_index].encoding != encoding : selected != target))
		return FT_Err_Invalid_CharMap_Handle;
	face_before.charmap = selected;
	if (memcmp(&face_before, face, sizeof(face_before)) ||
	    memcmp(&size_before, ctx->size, sizeof(size_before)) ||
	    memcmp(&slot_before, ctx->slot, sizeof(slot_before)))
		return FT_Err_Invalid_CharMap_Handle;

	page->map = selected;
	page->valid = 0;
#ifdef M2_FT_INDEX_CACHE
	page->scan_run = 0;
	page->scan_last = 0;
#endif
#ifdef M2_FT_INDEX_MEMO
	if (ctx->index_memo)
		memset(ctx->index_memo, 0, sizeof(*ctx->index_memo));
#endif
	/* Changing a charmap does not change the loaded glyph. Update only the
	 * recorded pointer; all other bytes and outline arrays remain checked. */
	if (ctx->outline.valid) {
		if (ctx->outline.face.charmap == old_map)
			ctx->outline.face.charmap = selected;
		else
			clear_outline_receipt(ctx);
	}
	return 0;
}

FT_Error FT_Set_Charmap(FT_Face face, FT_CharMap charmap)
{
	return change_charmap(face, charmap, 0, 0);
}

FT_Error FT_Select_Charmap(FT_Face face, FT_Encoding encoding)
{
	return change_charmap(face, NULL, (uint32_t)encoding, 1);
}

/* Guest spans must avoid private transport storage. Only read inputs may
 * refer to a published arena. */
static int valid_guest_span(const void *output, uint64_t size, int allow_arena)
{
	const uintptr_t address = (uintptr_t)output;
	if (!output || !size || size > UINTPTR_MAX - address)
		return 0;
	for (struct m2_x86_library *lib = owned_libraries; lib; lib = lib->next) {
		if (sfnt_spans_overlap(address, size, (uintptr_t)lib, sizeof(*lib)))
			return 0;
		for (struct m2_x86_owned_face *it = lib->faces; it; it = it->next) {
			const struct m2_x86_transport *ctx = &it->transport;
			const struct m2_outline_receipt *r = &ctx->outline;
			if (sfnt_spans_overlap(address, size, (uintptr_t)it, sizeof(*it)) ||
			    (!allow_arena && sfnt_spans_overlap(address, size, (uintptr_t)it->arena,
							 M2_FREETYPE_ARENA_BYTES)) ||
#ifdef M2_FT_STREAM
			    (it->transport.stream_bytes && sfnt_spans_overlap(address, size,
						 (uintptr_t)it->transport.stream_bytes, it->font_bytes)) ||
#endif
			    (ctx->outline_scratch && sfnt_spans_overlap(address, size,
				(uintptr_t)ctx->outline_scratch, ctx->outline_scratch_capacity)) ||
			    (r->allocation && sfnt_spans_overlap(address, size,
				(uintptr_t)r->allocation, r->allocation_bytes)) ||
			    (ctx->rendering_allocation && sfnt_spans_overlap(address, size,
				(uintptr_t)ctx->rendering_allocation, ctx->rendering_allocation_bytes)))
				return 0;
			const struct m2_sfnt_names *names = &it->names;
			if (names->entries && sfnt_spans_overlap(address, size, (uintptr_t)names->entries,
							       (uint64_t)names->count * sizeof(*names->entries)))
				return 0;
			if (names->entries && sfnt_spans_overlap(address, size, names->low, names->high - names->low)) {
				for (FT_UInt i = 0; i < names->count; ++i) {
					const struct m2_sfnt_name_entry *entry = names->entries[i];
					if (entry && sfnt_spans_overlap(address, size, (uintptr_t)entry,
								       sizeof(*entry) + entry->name.string_len))
						return 0;
				}
			}
		}
	}
	return 1;
}

static int valid_sfnt_output(const void *output, uint64_t size)
{
	return valid_guest_span(output, size, 0);
}

FT_Error FT_Outline_Get_Bitmap(FT_Library library, FT_Outline *outline, const FT_Bitmap *bitmap)
{
	_Static_assert(sizeof(FT_Vector) == 16 && sizeof(FT_Outline) == 40 && sizeof(FT_Bitmap) == 40 &&
		       offsetof(FT_Outline, points) == 8 && offsetof(FT_Outline, tags) == 16 &&
		       offsetof(FT_Outline, contours) == 24 && offsetof(FT_Outline, flags) == 32 &&
		       offsetof(FT_Bitmap, buffer) == 16 && offsetof(FT_Bitmap, num_grays) == 24 &&
		       offsetof(FT_Bitmap, pixel_mode) == 26 && offsetof(FT_Bitmap, palette) == 32,
		       "KFT1 outline bitmap LP64 ABI");
	struct m2_x86_library *lib = find_library(library);
	if (!lib)
		return FT_Err_Invalid_Library_Handle;
	if (!outline || (uintptr_t)outline % _Alignof(FT_Outline) ||
	    !valid_guest_span(outline, sizeof(*outline), 1))
		return FT_Err_Invalid_Outline;
	if (!bitmap || (uintptr_t)bitmap % _Alignof(FT_Bitmap) ||
	    !valid_guest_span(bitmap, sizeof(*bitmap), 1))
		return FT_Err_Invalid_Argument;
	if (outline->n_points < 1 || outline->n_points > 4096 ||
	    outline->n_contours < 1 || outline->n_contours > 1024 ||
	    outline->n_contours > outline->n_points)
		return FT_Err_Invalid_Outline;
	const unsigned allowed_flags = FT_OUTLINE_OWNER | FT_OUTLINE_EVEN_ODD_FILL |
		FT_OUTLINE_REVERSE_FILL | FT_OUTLINE_IGNORE_DROPOUTS | FT_OUTLINE_SMART_DROPOUTS |
		FT_OUTLINE_INCLUDE_STUBS | FT_OUTLINE_OVERLAP | FT_OUTLINE_HIGH_PRECISION | FT_OUTLINE_SINGLE_PASS;
	if ((unsigned)outline->flags & ~allowed_flags)
		return FT_Err_Invalid_Outline;
	const uint64_t points_bytes = (uint64_t)outline->n_points * sizeof(FT_Vector);
	const uint64_t tags_bytes = (uint64_t)outline->n_points;
	const uint64_t contours_bytes = (uint64_t)outline->n_contours * sizeof(short);
	if ((uintptr_t)outline->points % _Alignof(FT_Vector) ||
	    (uintptr_t)outline->contours % _Alignof(short) ||
	    !valid_guest_span(outline->points, points_bytes, 1) ||
	    !valid_guest_span(outline->tags, tags_bytes, 1) ||
	    !valid_guest_span(outline->contours, contours_bytes, 1))
		return FT_Err_Invalid_Outline;
	/* Wine may leave num_grays and the palette uninitialized. The Wasm
	 * snapshot validates curve data; only geometry and mode are used here. */
	if (bitmap->pixel_mode != FT_PIXEL_MODE_GRAY && bitmap->pixel_mode != FT_PIXEL_MODE_MONO)
		return FT_Err_Invalid_Argument;
	const unsigned row_bytes = bitmap->pixel_mode == FT_PIXEL_MODE_GRAY ? bitmap->width :
		bitmap->width / 8u + ((bitmap->width & 7u) != 0u);
	if (!bitmap->width || !bitmap->rows || bitmap->pitch <= 0 ||
	    (unsigned)bitmap->pitch < row_bytes)
		return FT_Err_Invalid_Argument;
	const uint64_t bytes = (uint64_t)(unsigned)bitmap->pitch * bitmap->rows;
	const uintptr_t output = (uintptr_t)bitmap->buffer;
	/* The raster may read all input arrays, so none may alias its target.
	 * Active face arenas are valid inputs but never raster destinations. */
	if (bytes > 1048576u || !valid_sfnt_output(bitmap->buffer, bytes) ||
	    sfnt_spans_overlap(output, bytes, (uintptr_t)outline, sizeof(*outline)) ||
	    sfnt_spans_overlap(output, bytes, (uintptr_t)bitmap, sizeof(*bitmap)) ||
	    sfnt_spans_overlap(output, bytes, (uintptr_t)outline->points, points_bytes) ||
	    sfnt_spans_overlap(output, bytes, (uintptr_t)outline->tags, tags_bytes) ||
	    sfnt_spans_overlap(output, bytes, (uintptr_t)outline->contours, contours_bytes))
		return FT_Err_Invalid_Argument;

	uint32_t status = UINT32_MAX;
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_OUTLINE_BITMAP, &status);
	request.lib_handle = lib->handle;
	request.font_va = (uint64_t)(uintptr_t)outline;
	request.out_bmp_meta_va = (uint64_t)(uintptr_t)bitmap;
	request.out_handle_va = (uint64_t)output;
	request.arena_cap = (uint32_t)bytes;
	const uint32_t transport = m2_transport(&request, 0);
	if (transport || (int32_t)status < 0)
		return FT_Err_Invalid_Stream_Operation;
	return (FT_Error)status;
}

static FT_Error sfnt_request(struct m2_x86_owned_face *owned, uint32_t tag,
			     FT_Long offset, uint64_t length, void *output)
{
	const struct m2_x86_transport *ctx = &owned->transport;
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_LOAD_SFNT_TABLE, &owned->status);
	request.face_handle = ctx->handle;
	request.char_code = tag;
	request.font_va = (uint64_t)(int64_t)offset;
	request.font_size = length;
	request.out_handle_va = (uint64_t)(uintptr_t)output;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	owned->status = UINT32_MAX;
	const uint32_t transport = m2_transport(&request, 0);
	const int32_t status = (int32_t)owned->status;
	if (transport || status < 0)
		return FT_Err_Invalid_Stream_Operation;
	return (FT_Error)status;
}

FT_Error FT_Load_Sfnt_Table(FT_Face face, FT_ULong tag, FT_Long offset,
			    FT_Byte *buffer, FT_ULong *length)
{
	_Static_assert(sizeof(FT_ULong) == 8 && sizeof(FT_Long) == 8, "KFT1 SFNT LP64 ABI");
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned || !valid_file_client_face(owned))
		return FT_Err_Invalid_Face_Handle;
	struct m2_x86_transport *ctx = &owned->transport;
	if (!valid_charmap_identity(ctx))
		return FT_Err_Invalid_CharMap_Handle;
	if (tag > UINT32_MAX || offset < 0 || (uint64_t)offset > owned->font_bytes)
		return FT_Err_Invalid_Argument;
	FT_ULong requested;
	if (length) {
		/* This code and the caller share the x86 address space. The Wasm
		 * side writes query results through the checked guest span. */
		if ((uintptr_t)length % _Alignof(FT_ULong) || !valid_sfnt_output(length, sizeof(*length)))
			return FT_Err_Invalid_Argument;
		requested = *length;
		if (!requested)
			return sfnt_request(owned, (uint32_t)tag, offset, 0, length);
		if (sfnt_spans_overlap((uintptr_t)buffer, requested, (uintptr_t)length, sizeof(*length)))
			return FT_Err_Invalid_Argument;
	} else {
		if (!buffer) return FT_Err_Invalid_Argument;
		/* The wire query always returns the full table size as an LE u64. */
		FT_ULong table_bytes = 0;
		FT_Error error = sfnt_request(owned, (uint32_t)tag, offset, 0, &table_bytes);
		if (error)
			return error;
		if (table_bytes > owned->font_bytes || (uint64_t)offset > table_bytes)
			return FT_Err_Invalid_Argument;
		requested = table_bytes;
		if (!requested)
			return 0;
	}
	if ((uint64_t)requested > owned->font_bytes - (uint64_t)offset ||
	    !valid_sfnt_output(buffer, requested))
		return FT_Err_Invalid_Argument;
	return sfnt_request(owned, (uint32_t)tag, offset, requested, buffer);
}

static uint64_t sfnt_read_le64(const uint8_t *bytes)
{
	uint64_t value = 0;
	for (unsigned i = 0; i < 8; ++i)
		value |= (uint64_t)bytes[i] << (8u * i);
	return value;
}

static uint16_t sfnt_read_le16(const uint8_t *bytes)
{
	return (uint16_t)((uint16_t)bytes[0] | (uint16_t)((uint16_t)bytes[1] << 8));
}

static uint32_t sfnt_read_le32(const uint8_t *bytes)
{
	return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
		((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static void *sfnt_table_address(struct m2_sfnt_tables *tables, unsigned tag)
{
	switch (tag) {
	case FT_SFNT_HEAD: return &tables->head;
	case FT_SFNT_MAXP: return &tables->maxp;
	case FT_SFNT_OS2:  return &tables->os2;
	case FT_SFNT_HHEA: return &tables->hhea;
	case FT_SFNT_VHEA: return &tables->vhea;
	case FT_SFNT_POST: return &tables->post;
	case FT_SFNT_PCLT: return &tables->pclt;
	default: return NULL;
	}
}

static int load_sfnt_tables(struct m2_x86_owned_face *owned)
{
	_Static_assert(FT_SFNT_HEAD == 0 && FT_SFNT_MAXP == 1 && FT_SFNT_OS2 == 2 &&
		       FT_SFNT_HHEA == 3 && FT_SFNT_VHEA == 4 && FT_SFNT_POST == 5 &&
		       FT_SFNT_PCLT == 6 && FT_SFNT_MAX == 7, "KFT1 SFNT tag order");
	_Static_assert(sizeof(TT_Header) <= 256 && sizeof(TT_MaxProfile) <= 256 &&
		       sizeof(TT_OS2) <= 256 && sizeof(TT_HoriHeader) <= 256 &&
		       sizeof(TT_VertHeader) <= 256 && sizeof(TT_Postscript) <= 256 &&
		       sizeof(TT_PCLT) <= 256, "KFT1 SFNT record slots");
	_Static_assert(_Alignof(TT_Header) <= _Alignof(uint64_t) &&
		       _Alignof(TT_MaxProfile) <= _Alignof(uint64_t) &&
		       _Alignof(TT_OS2) <= _Alignof(uint64_t) &&
		       _Alignof(TT_HoriHeader) <= _Alignof(uint64_t) &&
		       _Alignof(TT_VertHeader) <= _Alignof(uint64_t) &&
		       _Alignof(TT_Postscript) <= _Alignof(uint64_t) &&
		       _Alignof(TT_PCLT) <= _Alignof(uint64_t), "KFT1 SFNT record alignment");
	static const size_t sizes[FT_SFNT_MAX] = {
		sizeof(TT_Header), sizeof(TT_MaxProfile), sizeof(TT_OS2),
		sizeof(TT_HoriHeader), sizeof(TT_VertHeader), sizeof(TT_Postscript), sizeof(TT_PCLT)
	};
	_Alignas(uint64_t) uint8_t wire[16 + FT_SFNT_MAX * 256];
	memset(wire, 0xff, sizeof(wire));
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_SFNT_TABLES, &owned->status);
	request.face_handle = owned->transport.handle;
	request.arena_va = owned->transport.arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_handle_va = (uint64_t)(uintptr_t)wire;
	owned->status = UINT32_MAX;
	const uint32_t transport = m2_transport(&request, 0);
	if (transport || (int32_t)owned->status)
		return 0;
	if (sfnt_read_le16(wire + 14))
		return 0;
	struct m2_sfnt_tables candidate;
	memset(&candidate, 0, sizeof(candidate));
	for (unsigned i = 0; i < FT_SFNT_MAX; ++i) {
		const uint16_t bytes = sfnt_read_le16(wire + 2u * i);
		if (!bytes)
			continue;
		if (bytes != sizes[i])
			return 0;
		memcpy(sfnt_table_address(&candidate, i), wire + 16u + i * 256u, bytes);
		candidate.present |= UINT32_C(1) << i;
	}
	/* Metrics arrays belong to the private face and must never escape. */
	if (candidate.hhea.long_metrics || candidate.hhea.short_metrics ||
	    candidate.vhea.long_metrics || candidate.vhea.short_metrics)
		return 0;
	candidate.known = 1;
	memcpy(&owned->tables, &candidate, sizeof(candidate));
	return 1;
}

void *FT_Get_Sfnt_Table(FT_Face face, FT_Sfnt_Tag tag)
{
	const unsigned index = (unsigned)tag;
	if (index >= FT_SFNT_MAX)
		return NULL;
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned || !valid_file_client_face(owned) || !FT_IS_SFNT(face) ||
	    !valid_charmap_identity(&owned->transport))
		return NULL;
	if (!owned->tables.known && !load_sfnt_tables(owned))
		return NULL;
	return owned->tables.present & (UINT32_C(1) << index) ?
		sfnt_table_address(&owned->tables, index) : NULL;
}

static FT_Error sfnt_name_request(struct m2_x86_owned_face *owned, FT_UInt index,
				  int count_only, void *output)
{
	const struct m2_x86_transport *ctx = &owned->transport;
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_SFNT_NAME, &owned->status);
	request.face_handle = ctx->handle;
	request.pixel_size = count_only ? 1u : 0u;
	request.char_code = index;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_handle_va = (uint64_t)(uintptr_t)output;
	owned->status = UINT32_MAX;
	const uint32_t transport = m2_transport(&request, 0);
	const int32_t status = (int32_t)owned->status;
	if (transport || status < 0)
		return FT_Err_Invalid_Stream_Operation;
	return (FT_Error)status;
}

static FT_Error ensure_sfnt_name_count(struct m2_x86_owned_face *owned)
{
	struct m2_sfnt_names *names = &owned->names;
	if (names->count_known)
		return 0;
	_Alignas(uint64_t) uint8_t header[M2_SFNT_NAME_HEADER];
	memset(header, 0xff, sizeof(header));
	FT_Error error = sfnt_name_request(owned, 0, 1, header);
	if (error)
		return error;
	for (unsigned i = 0; i < 12; ++i)
		if (header[i])
			return FT_Err_Invalid_Stream_Operation;
	const uint32_t count = sfnt_read_le32(header + 12);
	if (count > M2_SFNT_NAME_MAX)
		return FT_Err_Invalid_Stream_Operation;
	names->count = count;
	names->count_known = 1;
	return 0;
}

FT_UInt FT_Get_Sfnt_Name_Count(FT_Face face)
{
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned || !valid_file_client_face(owned) || !valid_charmap_identity(&owned->transport) ||
	    ensure_sfnt_name_count(owned))
		return 0;
	return owned->names.count;
}

FT_Error FT_Get_Sfnt_Name(FT_Face face, FT_UInt index, FT_SfntName *name)
{
	_Static_assert(sizeof(FT_UShort) == 2 && sizeof(FT_UInt) == 4, "KFT1 SFNT name ABI");
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned || !valid_file_client_face(owned) || !valid_charmap_identity(&owned->transport) ||
	    !name || (uintptr_t)name % _Alignof(FT_SfntName) ||
	    !valid_sfnt_output(name, sizeof(*name)) || index >= M2_SFNT_NAME_MAX)
		return FT_Err_Invalid_Argument;
	FT_Error error = ensure_sfnt_name_count(owned);
	if (error)
		return error;
	struct m2_sfnt_names *names = &owned->names;
	if (index >= names->count)
		return FT_Err_Invalid_Argument;
	if (!names->entries) {
		names->entries = calloc(names->count, sizeof(*names->entries));
		if (!names->entries)
			return FT_Err_Out_Of_Memory;
	}
	struct m2_sfnt_name_entry *entry = names->entries[index];
	if (!entry) {
		/* The transport writes a header and exactly string_len bytes. The
		 * large staging allocation is released on every path. */
		uint8_t *raw = malloc(M2_SFNT_NAME_HEADER + M2_SFNT_NAME_MAX);
		if (!raw)
			return FT_Err_Out_Of_Memory;
		memset(raw, 0xff, M2_SFNT_NAME_HEADER);
		error = sfnt_name_request(owned, index, 0, raw);
		if (error) {
			free(raw);
			return error;
		}
		const uint32_t bytes = sfnt_read_le32(raw + 8);
		if (bytes > M2_SFNT_NAME_MAX || sfnt_read_le32(raw + 12) != names->count) {
			free(raw);
			return FT_Err_Invalid_Stream_Operation;
		}
		entry = calloc(1, sizeof(*entry) + bytes);
		if (!entry) {
			free(raw);
			return FT_Err_Out_Of_Memory;
		}
		entry->name.platform_id = sfnt_read_le16(raw);
		entry->name.encoding_id = sfnt_read_le16(raw + 2);
		entry->name.language_id = sfnt_read_le16(raw + 4);
		entry->name.name_id = sfnt_read_le16(raw + 6);
		entry->name.string_len = bytes;
		entry->name.string = bytes ? entry->bytes : NULL;
		if (bytes)
			memcpy(entry->bytes, raw + M2_SFNT_NAME_HEADER, bytes);
		free(raw);
		const uintptr_t low = (uintptr_t)entry, high = low + sizeof(*entry) + bytes;
		if (!names->low || low < names->low)
			names->low = low;
		if (high > names->high)
			names->high = high;
		names->entries[index] = entry;
	}
	*name = entry->name;
	return 0;
}

static void free_sfnt_names(struct m2_sfnt_names *names)
{
	if (names->entries) {
		for (FT_UInt i = 0; i < names->count; ++i)
			free(names->entries[i]);
		free(names->entries);
	}
	*names = (struct m2_sfnt_names){0};
}

FT_Error FT_Sfnt_Table_Info(FT_Face face, FT_UInt table_index, FT_ULong *tag, FT_ULong *length)
{
	_Static_assert(sizeof(FT_ULong) == 8 && sizeof(FT_UInt) == 4, "KFT1 SFNT info LP64 ABI");
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned || !valid_file_client_face(owned))
		return FT_Err_Invalid_Face_Handle;
	struct m2_x86_transport *ctx = &owned->transport;
	if (!valid_charmap_identity(ctx))
		return FT_Err_Invalid_CharMap_Handle;
	if (!length || (uintptr_t)length % _Alignof(FT_ULong) ||
	    !valid_sfnt_output(length, sizeof(*length)) ||
	    (tag && ((uintptr_t)tag % _Alignof(FT_ULong) || !valid_sfnt_output(tag, sizeof(*tag)) ||
		     sfnt_spans_overlap((uintptr_t)tag, sizeof(*tag), (uintptr_t)length, sizeof(*length)))))
		return FT_Err_Invalid_Argument;

	/* The producer returns both values in one checked span. Caller outputs
	 * remain untouched on transport, FreeType, or response validation errors. */
	_Alignas(uint64_t) uint8_t result[16];
	memset(result, 0xff, sizeof(result));
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_SFNT_TABLE_INFO, &owned->status);
	request.face_handle = ctx->handle;
	request.pixel_size = tag ? 0u : 1u;
	request.char_code = table_index;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_handle_va = (uint64_t)(uintptr_t)result;
	owned->status = UINT32_MAX;
	const uint32_t transport = m2_transport(&request, 0);
	const int32_t status = (int32_t)owned->status;
	if (transport || status < 0)
		return FT_Err_Invalid_Stream_Operation;
	if (status)
		return (FT_Error)status;
	const uint64_t result_tag = sfnt_read_le64(result);
	const uint64_t result_length = sfnt_read_le64(result + 8);
	if (result_tag > UINT32_MAX || (tag ? result_length > UINT32_MAX :
				       (result_tag != 0 || result_length > UINT16_MAX)))
		return FT_Err_Invalid_Stream_Operation;
	if (tag)
		*tag = (FT_ULong)result_tag;
	*length = (FT_ULong)result_length;
	return 0;
}

FT_Error FT_Render_Glyph(FT_GlyphSlot slot, FT_Render_Mode render_mode)
{
	struct m2_x86_owned_face *owned = find_file_client_slot(slot);
	if (!owned)
		return FT_Err_Invalid_Slot_Handle;
	struct m2_x86_transport *ctx = &owned->transport;
	if (ctx->outline_render_active)
		return FT_Err_Invalid_Slot_Handle;
	const int supported_mode = render_mode == FT_RENDER_MODE_NORMAL ||
		render_mode == FT_RENDER_MODE_LCD || render_mode == FT_RENDER_MODE_LCD_V;
	const int allow_transform = render_mode == FT_RENDER_MODE_LCD || render_mode == FT_RENDER_MODE_LCD_V;
	if (!supported_mode || ctx->transform_failed ||
	    !valid_file_client_face(owned) || !outline_receipt_matches(ctx, allow_transform)) {
		clear_outline_receipt(ctx);
		return !supported_mode ? FT_Err_Invalid_Argument : FT_Err_Invalid_Outline;
	}
	/* The private producer can render this publication exactly once. Consume
	 * the receipt even if the transport or output validation fails. Keep the
	 * accepted points privately until the returned view has been checked. */
	const FT_UInt glyph_index = slot->glyph_index;
	struct m2_outline_receipt receipt = ctx->outline;
	if (allow_transform && receipt.points_bytes)
		memcpy(receipt.data, slot->outline.points, receipt.points_bytes);
	ctx->outline = (struct m2_outline_receipt){0};
	ctx->outline_render_active = 1;
	ctx->rendering_allocation = receipt.allocation;
	ctx->rendering_allocation_bytes = receipt.allocation_bytes;
	FT_Error error = FT_Err_Cannot_Render_Glyph;
	uint64_t face_va = 0, slot_va = 0;
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_RENDER_OUTLINE, &owned->status);
	request.face_handle = ctx->handle;
	request.pixel_size = ctx->pixel_size;
	request.char_code = glyph_index;
	request.kerning_mode = (uint32_t)render_mode;
	request.flags = 0;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_face_va_slot = (uint64_t)(uintptr_t)&face_va;
	request.out_slot_va_slot = (uint64_t)(uintptr_t)&slot_va;
	if (lifecycle_call(&request, 0))
		goto done;
	error = FT_Err_Invalid_Slot_Handle;
	if (face_va != (uint64_t)(uintptr_t)ctx->face || slot_va != (uint64_t)(uintptr_t)ctx->slot)
		goto done;

	const FT_Bitmap *bitmap = &ctx->slot->bitmap;
	const int64_t pitch = bitmap->pitch;
	const uint64_t stride = (uint64_t)(pitch < 0 ? -pitch : pitch);
	const uint64_t bytes = (uint64_t)bitmap->rows * stride;
	error = FT_Err_Cannot_Render_Glyph;
	if (bytes > UINT32_MAX || (bytes && !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES,
							  bitmap->buffer, bytes)))
		goto done;
	struct m2_bitmap_meta_v1 meta = {
		.width = bitmap->width, .rows = bitmap->rows, .pitch = bitmap->pitch,
		.bitmap_left = slot->bitmap_left, .bitmap_top = slot->bitmap_top,
		.pixel_mode = bitmap->pixel_mode, .buffer_va = (uint64_t)(uintptr_t)bitmap->buffer,
		.byte_len = (uint32_t)bytes,
	};
	const FT_FaceRec *published_face = NULL;
	const FT_GlyphSlotRec *published_slot = NULL;
	if (validate_published_slot_mode_impl(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face_va, slot_va,
					      &meta, 1, render_mode, &published_face, &published_slot) ||
	    published_face != ctx->face || published_slot != ctx->slot ||
	    published_slot->glyph_index != glyph_index || published_face->size != ctx->size ||
	    published_face->family_name != ctx->family || published_face->style_name != ctx->style ||
	    ctx->size->metrics.x_ppem != ctx->pixel_size || ctx->size->metrics.y_ppem != ctx->pixel_size ||
	    !rendered_outline_matches(ctx, &receipt)) {
		error = FT_Err_Invalid_Slot_Handle;
		goto done;
	}
#ifdef M2_FT_STREAM
	if (!m2_ft_restore_stream(ctx)) {
		error = FT_Err_Invalid_Face_Handle;
		goto done;
	}
#endif
	((FT_GlyphSlot)ctx->slot)->library = ctx->public_library;
	ctx->meta = meta;
	error = 0;
done:
	ctx->rendering_allocation = NULL;
	ctx->rendering_allocation_bytes = 0;
	release_outline_receipt(ctx, &receipt);
	ctx->outline_render_active = 0;
	return error;
}

FT_Error FT_Set_Char_Size(FT_Face face, FT_F26Dot6 char_width, FT_F26Dot6 char_height,
			  FT_UInt horz_resolution, FT_UInt vert_resolution)
{
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned)
		return FT_Err_Invalid_Face_Handle;
#ifdef M2_FT_ADVANCE_CACHE
	invalidate_advances(&owned->transport);
#endif
	clear_outline_receipt(&owned->transport);
	if (!valid_file_client_face(owned))
		return FT_Err_Invalid_Face_Handle;
	if ((char_width && char_height && char_width != char_height) ||
	    (horz_resolution && vert_resolution && horz_resolution != vert_resolution))
		return FT_Err_Invalid_Argument;
	struct m2_x86_transport *ctx = &owned->transport;
	FT_FaceRec face_before;
	FT_GlyphSlotRec slot_before;
	FT_SizeRec size_before;
	memcpy(&face_before, face, sizeof(face_before));
	memcpy(&slot_before, ctx->slot, sizeof(slot_before));
	memcpy(&size_before, ctx->size, sizeof(size_before));
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_SET_CHAR_SIZE, &owned->status);
	request.face_handle = ctx->handle;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	/* These fields carry signed 64-bit values, not guest pointers. */
	request.font_va = (uint64_t)(int64_t)char_width;
	request.font_size = (uint64_t)(int64_t)char_height;
	request.pixel_size = horz_resolution;
	request.char_code = vert_resolution;
	const int32_t rc = lifecycle_call(&request, 0);
	if (memcmp(&face_before, face, sizeof(face_before)) ||
	    memcmp(&slot_before, ctx->slot, sizeof(slot_before)) ||
	    (rc && memcmp(&size_before, ctx->size, sizeof(size_before))) || rc ||
	    !valid_published_size(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, face) ||
	    !ctx->size->metrics.x_ppem || ctx->size->metrics.x_ppem != ctx->size->metrics.y_ppem)
		return FT_Err_Invalid_Pixel_Size;
	ctx->pixel_size = ctx->size->metrics.x_ppem;
	owned->binding.pixel_size = ctx->pixel_size;
	return 0;
}

static void transform_failed(struct m2_x86_transport *ctx, const char *stage, int32_t status)
{
	ctx->transform_failed = 1;
	fprintf(stderr, "KWFEX_M2_FREETYPE_TRANSFORM_ERROR stage=%s status=%d\n", stage, status);
	fflush(stderr);
}

void FT_Set_Transform(FT_Face face, FT_Matrix *matrix, FT_Vector *delta)
{
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned)
		return;
	struct m2_x86_transport *ctx = &owned->transport;
#ifdef M2_FT_ADVANCE_CACHE
	invalidate_advances(ctx);
#endif
	clear_outline_receipt(ctx);
	if (!valid_file_client_face(owned)) {
		transform_failed(ctx, "face", -1);
		return;
	}
	FT_FaceRec face_before;
	FT_GlyphSlotRec slot_before;
	FT_SizeRec size_before;
	memcpy(&face_before, face, sizeof(face_before));
	memcpy(&slot_before, ctx->slot, sizeof(slot_before));
	memcpy(&size_before, ctx->size, sizeof(size_before));
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_SET_TRANSFORM, &owned->status);
	request.face_handle = ctx->handle;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	/* Op 16 uses six signed 64-bit values in these fields. No caller
	 * pointers cross the transport. Null inputs mean identity and zero. */
	request.font_va = (uint64_t)(int64_t)(matrix ? matrix->xx : 0x10000L);
	request.font_size = (uint64_t)(int64_t)(matrix ? matrix->xy : 0);
	request.out_handle_va = (uint64_t)(int64_t)(matrix ? matrix->yx : 0);
	request.out_face_va_slot = (uint64_t)(int64_t)(matrix ? matrix->yy : 0x10000L);
	request.out_slot_va_slot = (uint64_t)(int64_t)(delta ? delta->x : 0);
	request.out_bmp_meta_va = (uint64_t)(int64_t)(delta ? delta->y : 0);
	const int32_t rc = lifecycle_call(&request, 0);
	if (rc) {
		transform_failed(ctx, "transport", rc);
		return;
	}
	if (memcmp(&face_before, face, sizeof(face_before)) ||
	    memcmp(&slot_before, ctx->slot, sizeof(slot_before)) ||
	    memcmp(&size_before, ctx->size, sizeof(size_before)) || !valid_file_client_face(owned)) {
		transform_failed(ctx, "published_view", -1);
		return;
	}
	/* A successful absolute transform makes this face usable again. */
	ctx->transform_failed = 0;
}
#endif

#ifdef M2_FT_FILE_CLIENT
#include "m2_freetype_library_info.inc"
#include "m2_freetype_properties.inc"
#include "m2_freetype_winfnt.inc"
#include "m2_freetype_advances.inc"
#include "m2_freetype_glyph_names.inc"
#endif

FT_Error FT_Init_FreeType(FT_Library *library)
{
	if (!library)
		return FT_Err_Invalid_Argument;
	*library = NULL;
	struct m2_x86_library *lib = calloc(1, sizeof(*lib));
	if (!lib)
		return FT_Err_Out_Of_Memory;
	uint32_t status;
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_INIT_LIBRARY, &status);
	request.out_handle_va = (uint64_t)(uintptr_t)&lib->handle;
	if (lifecycle_call(&request, 0) || !lib->handle) {
		free(lib);
		return FT_Err_Cannot_Open_Resource;
	}
#ifdef M2_FT_DSO_UNLOAD
	lib->owner_pid = m2_ft_scoped_enabled
		? atomic_load_explicit(&m2_ft_cookie_pid, memory_order_acquire) : getpid();
	lib->owner_cookie = request.reserved1;
#endif
	lib->next = owned_libraries;
	owned_libraries = lib;
	*library = (FT_Library)lib;
	return 0;
}

/* Retain ownership on a failed close so Done_FreeType can retry. */
static FT_Error close_owned_face(struct m2_x86_library *lib,
				 struct m2_x86_owned_face *owned)
{
	struct m2_x86_owned_face **link = &lib->faces;
	while (*link && *link != owned)
		link = &(*link)->next;
	if (!*link)
		return FT_Err_Invalid_Face_Handle;
#ifdef M2_FT_FILE_CLIENT
	/* A synchronous render may still hold the detached receipt and transport. */
	if (owned->transport.outline_render_active)
		return FT_Err_Invalid_Face_Handle;
	clear_outline_receipt(&owned->transport);
#endif
	if (owned->transport.handle) {
		struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_DONE_FACE, &owned->status);
		request.face_handle = owned->transport.handle;
		request.arena_va = owned->transport.arena_va;
		request.arena_cap = M2_FREETYPE_ARENA_BYTES;
		if (lifecycle_call(&request, 0))
			return FT_Err_Invalid_Face_Handle;
		owned->transport.handle = 0;
	}
	FT_Error error = owned->bound ? m2_x86_ft_unbind(&owned->binding) : 0;
	*link = owned->next;
#ifdef M2_FT_FILE_CLIENT
	free_sfnt_names(&owned->names);
	free(owned->transport.outline_scratch);
#endif
#ifdef M2_FT_STREAM
	free(owned->transport.stream_bytes);
#endif
	if (munmap(owned->arena, M2_FREETYPE_ARENA_BYTES) && !error)
		error = FT_Err_Invalid_Argument;
	free(owned);
	return error;
}

/* Retain one producer face across all references. Ownership is private,
 * independent of mutable public glyph, size and charmap state. */
FT_Error FT_Reference_Face(FT_Face face)
{
	struct m2_x86_owned_face *owned = find_bound_face(face, NULL);
	if (!owned || !owned->refs)
		return FT_Err_Invalid_Face_Handle;
	/* FreeType's internal reference count is a signed int. */
	if (owned->refs >= INT32_MAX)
		return FT_Err_Invalid_Argument;
	++owned->refs;
	return 0;
}

FT_Error FT_Done_Face(FT_Face face)
{
	struct m2_x86_library *lib = NULL;
	struct m2_x86_owned_face *owned = find_bound_face(face, &lib);
	if (!owned || !owned->refs)
		return FT_Err_Invalid_Face_Handle;
	if (owned->refs > 1) {
		--owned->refs;
		return 0;
	}
	/* Keep the last reference until the producer close succeeds. */
	return close_owned_face(lib, owned);
}

FT_Error FT_Done_FreeType(FT_Library library)
{
	struct m2_x86_library **link = &owned_libraries;
	while (*link && (FT_Library)*link != library)
		link = &(*link)->next;
	if (!*link || !m2_ft_library_current(*link))
		return FT_Err_Invalid_Library_Handle;
	struct m2_x86_library *lib = *link;
	while (lib->faces) {
		FT_Error error = close_owned_face(lib, lib->faces);
		if (error)
			return error;
	}
	uint32_t status;
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_DONE_LIBRARY, &status);
	request.lib_handle = lib->handle;
	if (lifecycle_call(&request, 0))
		return FT_Err_Invalid_Library_Handle;
	*link = lib->next;
#ifdef M2_FT_DSO_UNLOAD
	/* The host can reclaim an empty scope. Keep the old random value only
	 * to exclude it from the next initialization, and require a fresh
	 * scope before any further transport. Lifecycle operations serialize. */
	const uint64_t cookie = lib->owner_cookie;
	if (m2_ft_scoped_enabled && cookie) {
		struct m2_x86_library *it = owned_libraries;
		while (it && it->owner_cookie != cookie)
			it = it->next;
		if (!it && atomic_load_explicit(&m2_ft_cookie, memory_order_acquire) == cookie)
			atomic_store_explicit(&m2_ft_cookie_pid, 0, memory_order_release);
	}
#endif
	free(lib);
	return 0;
}

#ifdef M2_FT_DSO_UNLOAD
/* dlclose and normal process exit can unload this DSO without Wine calling
 * FT_Done_FreeType. A fork child inherits the list but not ownership of the
 * producer handles. Only close libraries created in this process. */
__attribute__((destructor)) static void m2_ft_dso_unload(void)
{
	const pid_t pid = getpid();
	struct m2_x86_library *lib = owned_libraries;
	while (lib) {
		/* A successful close frees lib; a failed close leaves it owned.
		 * Either way visit each entry once and never retry indefinitely. */
		struct m2_x86_library *next = lib->next;
		if (lib->owner_pid == pid && m2_ft_library_current(lib)) {
			const uint64_t handle = lib->handle;
			const FT_Error error = FT_Done_FreeType((FT_Library)lib);
			if (error)
				fprintf(stderr, "KWFEX_M2_FREETYPE_UNLOAD_ERROR pid=%ld handle=%llu error=%d\n",
					(long)pid, (unsigned long long)handle, (int)error);
		}
		lib = next;
	}
}
#endif

/* The provider takes its own copy before publishing a handle. No later
 * request refers to the caller's font bytes, only the validated length. */
__attribute__((visibility("hidden")))
FT_Error m2_ft_open_snapshot(FT_Library library, const FT_Byte *font,
			     FT_Long font_size, FT_Long face_index, FT_Face *face)
{
	if (!face)
		return FT_Err_Invalid_Argument;
	*face = NULL;
	struct m2_x86_library *lib = find_library(library);
	if (!lib)
		return FT_Err_Invalid_Library_Handle;
	if (!font || font_size <= 0 || (FT_ULong)font_size > 1048576u)
		return FT_Err_Invalid_Argument;
#ifdef M2_FT_FILE_CLIENT
	/* The transport supports collection indices, not named instances or
	 * FreeType's negative face-index metadata queries. */
	if (face_index < 0 || face_index > 0xffffL)
		return FT_Err_Invalid_Argument;
#else
	if (face_index != 0)
		return FT_Err_Invalid_Argument;
#endif
	struct m2_x86_owned_face *owned = calloc(1, sizeof(*owned));
	if (!owned)
		return FT_Err_Out_Of_Memory;
#ifdef M2_FT_FILE_CLIENT
	owned->font_bytes = (uint64_t)font_size;
#endif
	owned->arena = mmap(NULL, M2_FREETYPE_ARENA_BYTES, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (owned->arena == MAP_FAILED) {
		free(owned);
		return FT_Err_Out_Of_Memory;
	}
	struct m2_x86_transport *ctx = &owned->transport;
	ctx->arena_va = (uint64_t)(uintptr_t)owned->arena;
	ctx->status_out = &owned->status;
#ifdef M2_FT_INDEX_MEMO
	ctx->index_memo = &owned->index_memo;
#endif
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_NEW_MEMORY_FACE, &owned->status);
#ifdef M2_FT_FILE_CLIENT
	if (face_index) {
		request.op = M2_FT_NEW_MEMORY_FACE_INDEXED;
		request.char_code = (uint32_t)face_index;
	}
#endif
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.font_va = (uint64_t)(uintptr_t)font;
	request.font_size = (uint64_t)font_size;
	request.out_handle_va = (uint64_t)(uintptr_t)&ctx->handle;
	uint64_t record_va = 0, face_va = 0, slot_va = 0;
	request.out_face_va_slot = (uint64_t)(uintptr_t)&record_va;
	struct m2_new_face_ret_v1 retained = {
		.font_va = request.font_va, .font_size = request.font_size, .epoch = 1,
	};
	struct m2_new_face_generic_v1 generic = {0};
	struct m2_face_min_v1 compact = {0};
	struct m2_new_face_args_v1 args = {
		.library_handle = lib->handle,
		.ret_va = (uint64_t)(uintptr_t)&retained,
		.generic_va = (uint64_t)(uintptr_t)&generic,
		.face_out_va = (uint64_t)(uintptr_t)&compact,
	};
	const int32_t opened = lifecycle_call(&request, (uint64_t)(uintptr_t)&args);
	/* Track even a partially returned handle until it has been closed. */
	owned->next = lib->faces;
	lib->faces = owned;
	if (opened || !ctx->handle || !record_va) {
		FT_Error error = FT_Err_Cannot_Open_Resource;
		if (opened < -30 && opened >= -30 - 255)
			error = (FT_Error)(-opened - 30);
		(void)close_owned_face(lib, owned);
		return error;
	}
	request = lifecycle_request(M2_FT_PUBLISH_NEW_FACE, &owned->status);
	request.face_handle = ctx->handle;
	request.arena_va = ctx->arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_face_va_slot = (uint64_t)(uintptr_t)&face_va;
	request.out_slot_va_slot = (uint64_t)(uintptr_t)&slot_va;
	if (lifecycle_call(&request, 0) ||
	    !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES,
			    (const void *)(uintptr_t)face_va, sizeof(FT_FaceRec)) ||
	    !contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES,
			    (const void *)(uintptr_t)slot_va, sizeof(FT_GlyphSlotRec))) {
		(void)close_owned_face(lib, owned);
		return FT_Err_Invalid_Face_Handle;
	}
	FT_Face published = (FT_Face)(uintptr_t)face_va;
	FT_GlyphSlot slot = (FT_GlyphSlot)(uintptr_t)slot_va;
	if (published->glyph != slot || published->num_glyphs <= 0 ||
	    published->num_faces <= face_index || published->face_index != face_index ||
	    published->num_charmaps < 0 || published->num_charmaps > (FT_Int)M2_FREETYPE_MAX_CHARMAPS ||
	    (published->num_charmaps && !published->charmaps) ||
	    (!published->num_charmaps && (published->charmaps || published->charmap)) ||
	    !valid_published_size(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, published) ||
	    !valid_published_string(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, published->family_name) ||
	    !valid_published_string(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, published->style_name) ||
	    published->size->face != published || published->size->metrics.x_ppem ||
	    published->size->metrics.y_ppem || slot->face != published ||
	    slot->format != FT_GLYPH_FORMAT_NONE || slot->bitmap.buffer ||
	    slot->bitmap.width || slot->bitmap.rows || slot->outline.n_points ||
	    slot->outline.n_contours || slot->library || slot->internal ||
	    slot->generic.data || slot->generic.finalizer || published->internal ||
	    published->driver || published->memory || published->stream ||
	    !valid_published_charmaps(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, published) ||
	    published->generic.data || published->generic.finalizer) {
		(void)close_owned_face(lib, owned);
		return FT_Err_Invalid_Face_Handle;
	}
	ctx->base = lifecycle_request(0, &owned->status);
	ctx->face = published;
	ctx->slot = slot;
	ctx->size = published->size;
	ctx->family = published->family_name;
	ctx->style = published->style_name;
	ctx->num_glyphs = published->num_glyphs;
	ctx->public_library = (FT_Library)lib;
#ifdef M2_FT_FILE_CLIENT
	ctx->charmap.map = published->charmap;
	ctx->charmap.maps = published->charmaps;
	ctx->charmap.num_maps = published->num_charmaps;
	for (FT_Int i = 0; i < published->num_charmaps; ++i) {
		ctx->charmap.identities[i] = published->charmaps[i];
		memcpy(&ctx->charmap.records[i], published->charmaps[i], sizeof(FT_CharMapRec));
	}
#if defined(M2_FT_INDEX_CATALOG) && M2_FT_INDEX_CATALOG
	/* The open validation above checked each map's range, alignment and
	 * face. Record only the layout, never a grant to skip later checks. */
	struct m2_charmap_page *catalog = &ctx->charmap;
	if (catalog->num_maps > 0 &&
	    contains_range(ctx->arena_va, M2_FREETYPE_ARENA_BYTES, catalog->identities[0],
			   (uint64_t)catalog->num_maps * sizeof(catalog->records[0]))) {
		const uintptr_t first = (uintptr_t)catalog->identities[0];
		catalog->records_contiguous = 1;
		for (FT_Int i = 1; i < catalog->num_maps; ++i) {
			const uintptr_t address = (uintptr_t)catalog->identities[i];
			if (address < first || address - first != (size_t)i * sizeof(catalog->records[0])) {
				catalog->records_contiguous = 0;
				break;
			}
		}
	}
#endif
#endif
	FT_Error error = m2_x86_ft_bind(&owned->binding, published, 0, ctx,
		m2_x86_transport_load_render, m2_x86_transport_set_size,
		m2_x86_transport_get_char_index, m2_x86_transport_load_glyph,
		m2_x86_transport_kerning);
	if (error) {
		(void)close_owned_face(lib, owned);
		return error;
	}
	slot->library = ctx->public_library;
	owned->refs = 1;
	owned->bound = 1;
	*face = published;
	return 0;
}

#ifdef M2_FT_STREAM
/* Transfer a caller-owned malloc buffer only after validating the live face.
 * On error the caller retains it. The producer already holds its snapshot. */
__attribute__((visibility("hidden")))
FT_Error m2_ft_attach_file_stream(FT_Face face, FT_Byte *bytes, FT_Long length)
{
	struct m2_x86_library *lib = NULL;
	struct m2_x86_owned_face *owned = find_bound_face(face, &lib);
	if (!owned || !valid_file_client_face(owned) ||
	    !valid_charmap_identity(&owned->transport))
		return FT_Err_Invalid_Face_Handle;
#ifdef M2_FT_DSO_UNLOAD
	if (lib->owner_pid != getpid())
		return FT_Err_Invalid_Face_Handle;
#endif
	struct m2_x86_transport *ctx = &owned->transport;
	if (!bytes || length <= 0 || (uint64_t)length != owned->font_bytes ||
	    ctx->stream_bytes || ctx->guest_stream || face->stream)
		return FT_Err_Invalid_Argument;
	owned->stream = (FT_StreamRec){ .base = bytes, .size = (FT_ULong)length };
	ctx->stream_bytes = bytes;
	ctx->stream_size = (FT_ULong)length;
	ctx->guest_stream = &owned->stream;
	face->stream = ctx->guest_stream;
	return 0;
}
#endif

FT_Error FT_New_Memory_Face(FT_Library library, const FT_Byte *font,
			    FT_Long font_size, FT_Long face_index, FT_Face *face)
{
#ifdef M2_FT_STREAM
	if (!face)
		return FT_Err_Invalid_Argument;
	*face = NULL;
	if (!find_library(library))
		return FT_Err_Invalid_Library_Handle;
	if (!font || font_size <= 0 || (FT_ULong)font_size > 1048576u ||
	    face_index < 0 || face_index > 0xffffL)
		return FT_Err_Invalid_Argument;
	/* Memory faces retain a private copy, independent of the caller's bytes. */
	FT_Byte *copy = malloc((size_t)font_size);
	if (!copy)
		return FT_Err_Out_Of_Memory;
	memcpy(copy, font, (size_t)font_size);
	FT_Face opened = NULL;
	FT_Error error = m2_ft_open_snapshot(library, copy, font_size, face_index, &opened);
	if (!error) {
		error = m2_ft_attach_file_stream(opened, copy, font_size);
		if (error)
			(void)FT_Done_Face(opened);
	}
	if (error)
		free(copy);
	else
		*face = opened;
	return error;
#else
	return m2_ft_open_snapshot(library, font, font_size, face_index, face);
#endif
}
#endif

#ifndef M2_FT_FILE_CLIENT
static int capture_live_glyph(uint64_t arena_va, uint32_t code,
			      uint64_t face_va, uint64_t slot_va,
			      const struct m2_bitmap_meta_v1 *meta,
			      struct m2_dual_glyph *result)
{
	const FT_FaceRec *face;
	const FT_GlyphSlotRec *slot;
	if (validate_published_slot(arena_va, M2_FREETYPE_ARENA_BYTES,
				    face_va, slot_va, meta, &face, &slot) != 0 ||
	    meta->byte_len == 0)
		return -1;
	const size_t cap = 65536u;
	uint8_t *canonical = malloc(cap);
	if (!canonical)
		return -1;
	size_t used = 0;
	const int rc = append_glyph_record(canonical, cap, &used, code, slot,
					   slot->bitmap.buffer, meta->byte_len);
	if (rc == 0) {
		result->face_va = face_va;
		result->slot_va = slot_va;
		result->family_va = (uint64_t)(uintptr_t)face->family_name;
		result->style_va = (uint64_t)(uintptr_t)face->style_name;
		result->bitmap_va = meta->buffer_va;
		result->bitmap_bytes = meta->byte_len;
		digest_hex(slot->bitmap.buffer, meta->byte_len, result->bitmap_sha256);
		digest_hex(canonical, used, result->canonical_sha256);
	}
	free(canonical);
	return rc;
}

static int read_live_glyph(const struct m2_freetype_req_v1 *base,
			   uint32_t *status_out, uint64_t handle,
			   uint64_t arena_va, uint32_t code,
			   struct m2_dual_glyph *result)
{
	struct m2_freetype_req_v1 request = *base;
	struct m2_bitmap_meta_v1 meta = {0};
	request.op = M2_FT_PUBLISH_FULL_X86_SLOT;
	request.flags = 0;
	request.face_handle = handle;
	request.pixel_size = 32;
	request.char_code = code;
	request.arena_va = arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_face_va_slot = (uint64_t)(uintptr_t)&result->face_va;
	request.out_slot_va_slot = (uint64_t)(uintptr_t)&result->slot_va;
	*status_out = UINT32_MAX;
	if (m2_transport(&request, 0) != 0 || *status_out != 0)
		return -1;
	request.op = M2_FT_RENDER_GLYPH;
	request.out_bmp_meta_va = (uint64_t)(uintptr_t)&meta;
	*status_out = UINT32_MAX;
	if (m2_transport(&request, 0) != 0 || *status_out != 0)
		return -1;
	return capture_live_glyph(arena_va, code, result->face_va, result->slot_va,
				  &meta, result);
}

static void print_dual_glyph(const char *phase, uint32_t code,
			     const struct m2_dual_glyph *glyph)
{
	print_object_fields(phase, code, (const FT_FaceRec *)(uintptr_t)glyph->face_va,
			    (const FT_GlyphSlotRec *)(uintptr_t)glyph->slot_va);
	fprintf(stderr,
		"KWFEX_M2_FREETYPE_DUAL_GLYPH {\"phase\":\"%s\",\"code\":%u,"
		"\"face_va\":\"0x%llx\",\"slot_va\":\"0x%llx\","
		"\"family_va\":\"0x%llx\",\"style_va\":\"0x%llx\","
		"\"bitmap_va\":\"0x%llx\",\"bitmap_bytes\":%u,"
		"\"bitmap_sha256\":\"%s\",\"canonical_sha256\":\"%s\"}\n",
		phase, code, (unsigned long long)glyph->face_va,
		(unsigned long long)glyph->slot_va,
		(unsigned long long)glyph->family_va, (unsigned long long)glyph->style_va,
		(unsigned long long)glyph->bitmap_va, glyph->bitmap_bytes,
		glyph->bitmap_sha256, glyph->canonical_sha256);
}

#if !M2_FT_BENCH_THUNK
static int print_bitmap_hex(const uint8_t *bitmap, uint32_t bytes)
{
	static const char digits[] = "0123456789abcdef";
	if (bytes == 0)
		return 0;
	const size_t length = (size_t)bytes * 2u;
	char *hex = malloc(length);
	if (!hex)
		return -1;
	for (uint32_t i = 0; i < bytes; ++i) {
		const uint8_t byte = bitmap[i];
		hex[i * 2u] = digits[byte >> 4];
		hex[i * 2u + 1u] = digits[byte & 15u];
	}
	const int ok = fwrite(hex, 1, length, stderr) == length;
	free(hex);
	return ok ? 0 : -1;
}
#endif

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
	/* Anonymous mappings start zeroed. Leave unused pages cold so only the
	 * producer's actual output spans cause Linux page faults. */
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
	struct m2_face_min_v1 face_input = {0};
	struct m2_new_face_args_v1 packed_args = {
		.library_handle = lib_handle,
		.ret_va = (uint64_t)(uintptr_t)&face_ret,
		.generic_va = (uint64_t)(uintptr_t)&generic,
		.face_out_va = (uint64_t)(uintptr_t)&face_input,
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
	const struct FT_FaceRec_ *face =
		(const struct FT_FaceRec_ *)(uintptr_t)face_va;
	const struct FT_GlyphSlotRec_ *slot = face->glyph;
	if (!contains_range(arena_va, M2_FREETYPE_ARENA_BYTES,
			    face->family_name, 1) ||
	    !contains_range(arena_va, M2_FREETYPE_ARENA_BYTES,
			    face->style_name, 1))
		return stop_with_error("face_string_pointer_range", face_va,
				       arena_va, font, arena);
	if (slot != (const struct FT_GlyphSlotRec_ *)(uintptr_t)slot_va ||
	    face->num_glyphs != 6253 ||
	    face->family_name == NULL || strcmp(face->family_name, "DejaVu Sans") != 0)
		return stop_with_error("direct_face_dereference", face->num_glyphs,
				       6253, font, arena);
	if (face->available_sizes || !valid_published_charmaps(arena_va,
		    M2_FREETYPE_ARENA_BYTES, face) || face->generic.data ||
	    face->generic.finalizer || !valid_published_size(arena_va,
		    M2_FREETYPE_ARENA_BYTES, face) || face->driver ||
	    face->memory || face->stream || face->extensions || face->internal ||
	    slot->library || slot->face != face || slot->next || slot->generic.data ||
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

	/* The producer publishes the complete LP64 FT_GlyphSlotRec and FT_Bitmap.
	 * This x86 guest only validates and reads those Linux-MM objects. */
	if (validate_published_slot(arena_va, M2_FREETYPE_ARENA_BYTES, face_va,
				    slot_va, &bitmap_meta, &face, &slot) != 0)
		return stop_with_error("direct_bitmap_dereference", slot->bitmap.width,
				       bitmap_meta.width, font, arena);
	char bitmap_sha256[65];
	digest_hex(slot->bitmap.buffer, bitmap_meta.byte_len, bitmap_sha256);
	print_object_fields("initial", 'A', face, slot);

	request.op = M2_FT_DONE_FACE;
	status_out = UINT32_MAX;
	status = m2_transport(&request, 0);
	if (status != 0 || status_out != 0)
		return stop_with_error("done_face", status, 0, font, arena);

	fprintf(stderr,
		"KWFEX_M2_FREETYPE_GUEST_PASS {\"profile\":\"up64\",\"version\":\"2.13.3\",\"font\":\"%s\",\"num_glyphs\":%ld,\"glyph\":\"A\",\"metrics\":{\"width\":%lld,\"height\":%lld,\"horiBearingX\":%lld,\"horiBearingY\":%lld,\"horiAdvance\":%lld,\"vertBearingX\":%lld,\"vertBearingY\":%lld,\"vertAdvance\":%lld},\"advance_x\":%lld,\"advance_y\":%lld,\"bitmap_width\":%u,\"bitmap_rows\":%u,\"bitmap_pitch\":%d,\"bitmap_left\":%d,\"bitmap_top\":%d,\"pixel_mode\":%u,\"bitmap_bytes\":%u,\"bitmap_sha256\":\"%s\",\"face_va\":\"0x%llx\",\"slot_va\":\"0x%llx\",\"guest_slot_repair\":false,\"transparent_object_sharing\":true,\"mem0_pointer_escape\":false}\n",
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

	/* Keep the original glyph=A six-call lifecycle above as a separate witness.
	 * Re-open a face in the same resident module, then compare a broader glyph
	 * set through direct Linux-MM struct and bitmap dereferences. */
	face_handle = 0;
	face_va = 0;
	slot_va = 0;
	face_ret.font_va = (uint64_t)(uintptr_t)font;
	face_ret.font_size = font_size;
	face_ret.epoch = 1;
	packed_args.library_handle = lib_handle;
	packed_args.ret_va = (uint64_t)(uintptr_t)&face_ret;
	packed_args.generic_va = (uint64_t)(uintptr_t)&generic;
	packed_args.face_out_va = (uint64_t)(uintptr_t)&face_input;
	request.op = M2_FT_NEW_MEMORY_FACE;
	request.epoch = 1;
	request.arena_va = arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_handle_va = (uint64_t)(uintptr_t)&face_handle;
	request.out_face_va_slot = (uint64_t)(uintptr_t)&face_va;
	status_out = UINT32_MAX;
	status = m2_transport(&request, (uint64_t)(uintptr_t)&packed_args);
	if (status != 0 || status_out != 0 || face_handle == 0 || face_va == 0)
		return stop_with_error("multi_new_memory_face", status, 0, font, arena);

	/* The retained 24-byte record from open is distinct from the full
	 * FT_FaceRec snapshot published alongside each glyph. */
	const uint64_t primary_record = face_va;
	/* Keep two real FreeType faces live at once. The second publishes into a
	 * disjoint Linux mapping and gets its own producer handle. */
	void *second_arena = mmap(NULL, M2_FREETYPE_ARENA_BYTES,
				  PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
				  -1, 0);
	if (second_arena == MAP_FAILED)
		return stop_with_error("dual_arena", errno, 0, font, arena);
	const uint64_t second_arena_va = (uint64_t)(uintptr_t)second_arena;
	if (!(second_arena_va + M2_FREETYPE_ARENA_BYTES <= arena_va ||
	      arena_va + M2_FREETYPE_ARENA_BYTES <= second_arena_va))
		return stop_with_error("dual_arena_overlap", second_arena_va,
				       arena_va, font, arena);
	uint64_t second_handle = 0, second_face_va = 0;
	request.op = M2_FT_NEW_MEMORY_FACE;
	request.arena_va = second_arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_handle_va = (uint64_t)(uintptr_t)&second_handle;
	request.out_face_va_slot = (uint64_t)(uintptr_t)&second_face_va;
	status_out = UINT32_MAX;
	status = m2_transport(&request, (uint64_t)(uintptr_t)&packed_args);
	if (status != 0 || status_out != 0 || second_handle == 0 ||
	    second_handle == face_handle || second_face_va == 0 ||
	    !contains_range(second_arena_va, M2_FREETYPE_ARENA_BYTES,
			    (const void *)(uintptr_t)second_face_va, sizeof(struct m2_face_min_v1)))
		return stop_with_error("dual_new_memory_face", status, 0, font, arena);

	/* Both faces must retain their own usable font data after the guest
	 * overwrites the original source. No guest object fields are repaired. */
#if !M2_FT_BENCH_THUNK
	const uint64_t source_va = (uint64_t)(uintptr_t)font;
#endif
	memset(font, 0, (size_t)font_size);
	const volatile uint8_t *zero_check = font;
	for (uint64_t i = 0; i < font_size; ++i)
		if (zero_check[i] != 0)
			return stop_with_error("dual_source_zero", i, 0, font, arena);
	struct m2_dual_glyph primary_probe = {0}, second_probe = {0};
	if (read_live_glyph(&request, &status_out, face_handle, arena_va, 'A',
			    &primary_probe) != 0 || primary_probe.face_va == primary_record)
		return stop_with_error("dual_primary_glyph", primary_probe.face_va,
				       face_va, font, arena);
	const struct FT_FaceRec_ *primary_face =
		(const struct FT_FaceRec_ *)(uintptr_t)primary_probe.face_va;
	const struct FT_GlyphSlotRec_ *primary_slot =
		(const struct FT_GlyphSlotRec_ *)(uintptr_t)primary_probe.slot_va;
	const char *cached_family = primary_face->family_name;
	const char *cached_style = primary_face->style_name;
	const FT_SizeRec *cached_size = primary_face->size;
	FT_SizeRec primary_size_copy;
	memcpy(&primary_size_copy, cached_size, sizeof(primary_size_copy));
	FT_FaceRec primary_face_copy;
	FT_GlyphSlotRec primary_slot_copy;
	memcpy(&primary_face_copy, primary_face, sizeof(primary_face_copy));
	memcpy(&primary_slot_copy, primary_slot, sizeof(primary_slot_copy));
	if (read_live_glyph(&request, &status_out, second_handle, second_arena_va,
			    'B', &second_probe) != 0 ||
	    second_probe.face_va == second_face_va)
		return stop_with_error("dual_secondary_glyph", second_probe.face_va,
				       second_face_va, font, arena);
	const struct FT_FaceRec_ *second_full_face =
		(const struct FT_FaceRec_ *)(uintptr_t)second_probe.face_va;
	const struct FT_GlyphSlotRec_ *second_full_slot =
		(const struct FT_GlyphSlotRec_ *)(uintptr_t)second_probe.slot_va;
	if (primary_face == second_full_face || primary_slot == second_full_slot ||
	    cached_size == second_full_face->size ||
	    second_full_face->size->face != second_full_face ||
	    cached_size->face != primary_face ||
	    primary_slot->face != primary_face || second_full_slot->face != second_full_face ||
	    primary_slot->face == second_full_face || second_full_slot->face == primary_face)
		return stop_with_error("dual_face_cross_link", second_probe.face_va,
				       primary_probe.face_va, font, arena);
	FT_FaceRec second_face_copy;
	FT_GlyphSlotRec second_slot_copy;
	const FT_SizeRec *second_size = second_full_face->size;
	FT_SizeRec second_size_copy;
	memcpy(&second_face_copy, second_full_face, sizeof(second_face_copy));
	memcpy(&second_slot_copy, second_full_slot, sizeof(second_slot_copy));
	memcpy(&second_size_copy, second_size, sizeof(second_size_copy));
	char primary_bitmap_after[65];
	digest_hex((const uint8_t *)(uintptr_t)primary_probe.bitmap_va,
		   primary_probe.bitmap_bytes, primary_bitmap_after);
	if (memcmp(&primary_face_copy, primary_face, sizeof(primary_face_copy)) ||
	    memcmp(&primary_slot_copy, primary_slot, sizeof(primary_slot_copy)) ||
	    memcmp(&primary_size_copy, cached_size, sizeof(primary_size_copy)) ||
	    strcmp(primary_bitmap_after, primary_probe.bitmap_sha256))
		return stop_with_error("dual_primary_changed", face_va, 0, font, arena);
	print_dual_glyph("primary", 'A', &primary_probe);
	print_dual_glyph("secondary", 'B', &second_probe);
	fflush(stderr);
	face_va = primary_probe.face_va;
	slot_va = primary_probe.slot_va;
	request.face_handle = face_handle;
	request.pixel_size = M2_X86_FT_PPEM;
	request.arena_va = arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_face_va_slot = (uint64_t)(uintptr_t)&face_va;
	request.out_slot_va_slot = (uint64_t)(uintptr_t)&slot_va;

	/* Pair each op-2 handle with its independently validated full view.
	 * The thunk resolves only these explicit registrations. */
	struct m2_x86_transport primary_transport = {
		.base = request, .status_out = &status_out, .handle = face_handle,
		.arena_va = arena_va, .face = primary_face, .slot = primary_slot,
		.size = cached_size, .family = cached_family, .style = cached_style,
		.num_glyphs = primary_face->num_glyphs,
		.strict_mapped = 1,
		.pixel_size = M2_X86_FT_PPEM,
	};
	struct m2_x86_transport secondary_transport = {
		.base = request, .status_out = &status_out, .handle = second_handle,
		.arena_va = second_arena_va, .face = second_full_face,
		.slot = second_full_slot, .size = second_size,
		.family = second_full_face->family_name, .style = second_full_face->style_name,
		.num_glyphs = second_full_face->num_glyphs,
		.strict_mapped = 1,
		.pixel_size = M2_X86_FT_PPEM,
	};
	struct m2_x86_ft_binding primary_binding = {0}, secondary_binding = {0};
	FT_Face primary_public = (FT_Face)(uintptr_t)primary_probe.face_va;
	FT_Face secondary_public = (FT_Face)(uintptr_t)second_probe.face_va;
	if (m2_x86_ft_bind(&primary_binding, primary_public, M2_X86_FT_PPEM, &primary_transport,
			   m2_x86_transport_load_render, m2_x86_transport_set_size,
			   m2_x86_transport_get_char_index, m2_x86_transport_load_glyph,
			   m2_x86_transport_kerning) != 0)
		return stop_with_error("thunk_bind_primary", 0, 1, font, arena);
	/* A real, live but unregistered face must be rejected without transport. */
	const FT_Error unknown_face_error = m2_freetype_x86_consumer_load_char(
		secondary_public, 'A', FT_LOAD_NO_BITMAP | FT_LOAD_RENDER);
	const FT_Error flags_error = m2_freetype_x86_consumer_load_char(
		primary_public, 'A', FT_LOAD_NO_BITMAP);
	const FT_Error unknown_size = FT_Set_Pixel_Sizes(secondary_public, 0, M2_X86_FT_PPEM);
	const FT_Error zero_size = FT_Set_Pixel_Sizes(primary_public, 0, 0);
	const FT_Error unequal_size = FT_Set_Pixel_Sizes(primary_public, 24, 48);
	const FT_Error oversized = FT_Set_Pixel_Sizes(primary_public, 0, 65536u);
	const FT_Error bad_index = FT_Load_Glyph(primary_public,
		(FT_UInt)primary_public->num_glyphs, M2_X86_FT_LOAD_FLAGS);
	const FT_Error bad_glyph_flags = FT_Load_Glyph(primary_public, 0, FT_LOAD_NO_BITMAP);
	FT_Vector kerning_probe = {123, -456};
	const FT_Error bad_kern_face = FT_Get_Kerning(NULL, 0, 0, FT_KERNING_DEFAULT, &kerning_probe);
	const FT_Error bad_kern_mode = FT_Get_Kerning(primary_public, 0, 0, 3, &kerning_probe);
	const FT_Error bad_kern_index = FT_Get_Kerning(primary_public, 0,
		(FT_UInt)primary_public->num_glyphs, FT_KERNING_DEFAULT, &kerning_probe);
	const FT_Error aliased_kern = FT_Get_Kerning(primary_public, 0, 0,
		FT_KERNING_DEFAULT, &primary_public->glyph->advance);
	if (unknown_face_error != FT_Err_Invalid_Face_Handle ||
	    flags_error != FT_Err_Invalid_Argument || primary_transport.publish_calls ||
	    unknown_size != FT_Err_Invalid_Face_Handle || zero_size != FT_Err_Invalid_Argument ||
	    unequal_size != FT_Err_Invalid_Argument || oversized != FT_Err_Invalid_Argument ||
	    bad_index != FT_Err_Invalid_Glyph_Index || bad_glyph_flags != FT_Err_Invalid_Argument ||
	    bad_kern_face != FT_Err_Invalid_Face_Handle || bad_kern_mode != FT_Err_Invalid_Argument ||
	    bad_kern_index != FT_Err_Invalid_Glyph_Index || aliased_kern != FT_Err_Invalid_Argument ||
	    kerning_probe.x != 123 || kerning_probe.y != -456 ||
	    primary_transport.render_calls || primary_transport.size_calls ||
	    primary_transport.index_calls || primary_transport.glyph_calls || primary_transport.kerning_calls ||
	    m2_x86_ft_bind(&secondary_binding, secondary_public, M2_X86_FT_PPEM, &secondary_transport,
			   m2_x86_transport_load_render, m2_x86_transport_set_size,
			   m2_x86_transport_get_char_index, m2_x86_transport_load_glyph,
			   m2_x86_transport_kerning) != 0)
		return stop_with_error("thunk_registration_checks", unknown_face_error,
				       FT_Err_Invalid_Face_Handle, font, arena);

#if M2_FT_BENCH_THUNK
	/* The benchmark owns the timed interval. The existing FT_Load_Char hook
	 * validates each publication without writing or logging the public graph. */
	const int bench_result = m2_ft_bench(primary_public);
	const uint32_t expected_calls = 7u * M2_FREETYPE_MULTI_COUNT;
	const FT_FaceRec *bench_face = NULL;
	const FT_GlyphSlotRec *bench_slot = NULL;
	char second_bitmap_after[65];
	digest_hex((const uint8_t *)(uintptr_t)second_probe.bitmap_va,
		   second_probe.bitmap_bytes, second_bitmap_after);
	const int bench_view_valid = validate_published_slot(arena_va,
		M2_FREETYPE_ARENA_BYTES, primary_probe.face_va, primary_probe.slot_va,
		&primary_transport.meta, &bench_face, &bench_slot) == 0 &&
		bench_face == primary_face && bench_slot == primary_slot &&
		bench_face->size == cached_size && bench_face->family_name == cached_family &&
		bench_face->style_name == cached_style &&
		memcmp(&second_face_copy, second_full_face, sizeof(second_face_copy)) == 0 &&
		memcmp(&second_slot_copy, second_full_slot, sizeof(second_slot_copy)) == 0 &&
		memcmp(&second_size_copy, second_size, sizeof(second_size_copy)) == 0 &&
		strcmp(second_bitmap_after, second_probe.bitmap_sha256) == 0;
	const int bench_counts_valid =
		primary_transport.successful_calls == expected_calls &&
		primary_transport.publish_calls == expected_calls &&
		primary_transport.render_calls == expected_calls * M2_FT_RENDER_CALLS_PER_LOAD &&
		primary_transport.size_calls == 0 &&
		secondary_transport.successful_calls == 0 && secondary_transport.publish_calls == 0 &&
		secondary_transport.render_calls == 0 && secondary_transport.size_calls == 0;
	/* Preserve the original benchmark's 448-call accounting before the
	 * independent text phase uses the same binding. */
	const uint32_t bench_primary_calls = primary_transport.successful_calls;
	const uint32_t bench_primary_op5 = primary_transport.publish_calls;
	const uint32_t bench_primary_op4 = primary_transport.render_calls;
	const uint32_t bench_secondary_calls = secondary_transport.successful_calls;
	const uint32_t bench_secondary_op5 = secondary_transport.publish_calls;
	const uint32_t bench_secondary_op4 = secondary_transport.render_calls;
	int text_result = -1, text_counts_valid = 0, text_view_valid = 0;
	if (!bench_result && bench_view_valid && bench_counts_valid) {
		text_result = m2_ft_text(primary_public);
		const FT_FaceRec *text_face = NULL;
		const FT_GlyphSlotRec *text_slot = NULL;
		char text_second_bitmap_after[65];
		digest_hex((const uint8_t *)(uintptr_t)second_probe.bitmap_va,
			   second_probe.bitmap_bytes, text_second_bitmap_after);
		text_view_valid = !text_result && validate_published_slot_impl(arena_va,
			M2_FREETYPE_ARENA_BYTES, primary_probe.face_va, primary_probe.slot_va,
			&primary_transport.meta, 1, &text_face, &text_slot) == 0 &&
			text_face == primary_face && text_slot == primary_slot &&
			text_face->size == cached_size && text_face->family_name == cached_family &&
			text_face->style_name == cached_style &&
			memcmp(&second_face_copy, second_full_face, sizeof(second_face_copy)) == 0 &&
			memcmp(&second_slot_copy, second_full_slot, sizeof(second_slot_copy)) == 0 &&
			memcmp(&second_size_copy, second_size, sizeof(second_size_copy)) == 0 &&
			strcmp(text_second_bitmap_after, second_probe.bitmap_sha256) == 0;
		const uint32_t total = expected_calls + 16u;
		text_counts_valid =
			primary_transport.successful_calls - bench_primary_calls == 16u &&
			primary_transport.publish_calls - bench_primary_op5 == 16u &&
			primary_transport.render_calls - bench_primary_op4 == 16u * M2_FT_RENDER_CALLS_PER_LOAD &&
			primary_transport.successful_calls == total && primary_transport.publish_calls == total &&
			primary_transport.render_calls == total * M2_FT_RENDER_CALLS_PER_LOAD &&
			primary_transport.size_calls == 0 &&
			secondary_transport.successful_calls == 0 && secondary_transport.publish_calls == 0 &&
			secondary_transport.render_calls == 0 && secondary_transport.size_calls == 0;
	}

	/* Keep the text phase's accounting separate from the resize phase. */
	const uint32_t text_primary_calls = primary_transport.successful_calls;
	const uint32_t text_primary_op5 = primary_transport.publish_calls;
	const uint32_t text_primary_op4 = primary_transport.render_calls;
	int resize_result = -1, resize_counts_valid = 0, resize_view_valid = 0;
	if (!bench_result && bench_view_valid && bench_counts_valid &&
	    !text_result && text_view_valid && text_counts_valid) {
		resize_result = m2_ft_resize(primary_public);
		const FT_FaceRec *resize_face = NULL;
		const FT_GlyphSlotRec *resize_slot = NULL;
		char resize_second_bitmap_after[65];
		digest_hex((const uint8_t *)(uintptr_t)second_probe.bitmap_va,
			   second_probe.bitmap_bytes, resize_second_bitmap_after);
		resize_view_valid = !resize_result &&
			validate_published_slot(arena_va, M2_FREETYPE_ARENA_BYTES,
				primary_probe.face_va, primary_probe.slot_va, &primary_transport.meta,
				&resize_face, &resize_slot) == 0 &&
			resize_face == primary_face && resize_slot == primary_slot &&
			resize_face->size == cached_size && cached_size->metrics.x_ppem == M2_X86_FT_PPEM &&
			cached_size->metrics.y_ppem == M2_X86_FT_PPEM &&
			primary_transport.pixel_size == M2_X86_FT_PPEM &&
			resize_face->family_name == cached_family && resize_face->style_name == cached_style &&
			memcmp(&second_face_copy, second_full_face, sizeof(second_face_copy)) == 0 &&
			memcmp(&second_slot_copy, second_full_slot, sizeof(second_slot_copy)) == 0 &&
			memcmp(&second_size_copy, second_size, sizeof(second_size_copy)) == 0 &&
			strcmp(resize_second_bitmap_after, second_probe.bitmap_sha256) == 0;
		resize_counts_valid =
			primary_transport.size_calls == 3u &&
			primary_transport.successful_calls - text_primary_calls == 3u &&
			primary_transport.publish_calls - text_primary_op5 == 3u &&
			primary_transport.render_calls - text_primary_op4 == 3u * M2_FT_RENDER_CALLS_PER_LOAD &&
			secondary_transport.successful_calls == 0 && secondary_transport.publish_calls == 0 &&
			secondary_transport.render_calls == 0 && secondary_transport.size_calls == 0 &&
			secondary_transport.pixel_size == M2_X86_FT_PPEM;
	}

	const uint32_t resize_primary_set = primary_transport.size_calls;
	const uint32_t resize_primary_op5 = primary_transport.publish_calls;
	const uint32_t resize_primary_op4 = primary_transport.render_calls;
	int indexed_result = -1, indexed_counts_valid = 0, indexed_view_valid = 0;
	if (!resize_result && resize_view_valid && resize_counts_valid) {
		indexed_result = m2_ft_indexed(primary_public);
		const FT_FaceRec *indexed_face = NULL;
		const FT_GlyphSlotRec *indexed_slot = NULL;
		char indexed_second_bitmap_after[65];
		digest_hex((const uint8_t *)(uintptr_t)second_probe.bitmap_va,
			   second_probe.bitmap_bytes, indexed_second_bitmap_after);
		indexed_view_valid = !indexed_result &&
			validate_published_slot_impl(arena_va, M2_FREETYPE_ARENA_BYTES,
				primary_probe.face_va, primary_probe.slot_va, &primary_transport.meta,
				1, &indexed_face, &indexed_slot) == 0 &&
			indexed_face == primary_face && indexed_slot == primary_slot &&
			indexed_face->size == cached_size && cached_size->metrics.x_ppem == M2_X86_FT_PPEM &&
			cached_size->metrics.y_ppem == M2_X86_FT_PPEM &&
			primary_transport.pixel_size == M2_X86_FT_PPEM &&
			memcmp(&second_face_copy, second_full_face, sizeof(second_face_copy)) == 0 &&
			memcmp(&second_slot_copy, second_full_slot, sizeof(second_slot_copy)) == 0 &&
			memcmp(&second_size_copy, second_size, sizeof(second_size_copy)) == 0 &&
			strcmp(indexed_second_bitmap_after, second_probe.bitmap_sha256) == 0;
		indexed_counts_valid =
			primary_transport.index_calls == 6u && primary_transport.index_errors == 0 &&
			primary_transport.glyph_calls == 6u && primary_transport.successful_glyph_calls == 6u &&
			primary_transport.size_calls == resize_primary_set &&
			primary_transport.publish_calls == resize_primary_op5 &&
			primary_transport.render_calls == resize_primary_op4 &&
			primary_transport.successful_calls == text_primary_calls + 3u &&
			secondary_transport.index_calls == 0 && secondary_transport.index_errors == 0 &&
			secondary_transport.glyph_calls == 0 && secondary_transport.successful_glyph_calls == 0 &&
			secondary_transport.successful_calls == 0 && secondary_transport.publish_calls == 0 &&
			secondary_transport.render_calls == 0 && secondary_transport.size_calls == 0 &&
			secondary_transport.pixel_size == M2_X86_FT_PPEM;
	}

	/* Indexed and kerning each have their own accounting. The kerning
	 * phase may look up glyphs but must not load or change the slot. */
	const uint32_t indexed_primary_op8 = primary_transport.index_calls;
	const uint32_t indexed_primary_op9 = primary_transport.glyph_calls;
	const uint32_t indexed_primary_errors = primary_transport.index_errors;
	int kerning_result = -1, kerning_counts_valid = 0, kerning_view_valid = 0;
	if (!indexed_result && indexed_view_valid && indexed_counts_valid) {
		FT_FaceRec face_before;
		FT_GlyphSlotRec slot_before;
		FT_SizeRec size_before;
		uint8_t data_before[4][32], data_after[4][32];
		memcpy(&face_before, primary_face, sizeof(face_before));
		memcpy(&slot_before, primary_slot, sizeof(slot_before));
		memcpy(&size_before, cached_size, sizeof(size_before));
		if (!glyph_data_digest(&primary_transport, &slot_before, data_before)) {
			kerning_result = m2_ft_kerning(primary_public);
			kerning_view_valid = !kerning_result &&
				!memcmp(&face_before, primary_face, sizeof(face_before)) &&
				!memcmp(&slot_before, primary_slot, sizeof(slot_before)) &&
				!memcmp(&size_before, cached_size, sizeof(size_before)) &&
				!glyph_data_digest(&primary_transport, &slot_before, data_after) &&
				!memcmp(data_before, data_after, sizeof(data_before)) &&
				!memcmp(&second_face_copy, second_full_face, sizeof(second_face_copy)) &&
				!memcmp(&second_slot_copy, second_full_slot, sizeof(second_slot_copy)) &&
				!memcmp(&second_size_copy, second_size, sizeof(second_size_copy));
			char second_after[65];
			digest_hex((const uint8_t *)(uintptr_t)second_probe.bitmap_va,
				   second_probe.bitmap_bytes, second_after);
			kerning_view_valid = kerning_view_valid &&
				!strcmp(second_after, second_probe.bitmap_sha256);
			kerning_counts_valid =
				primary_transport.index_calls - indexed_primary_op8 == 4u &&
				primary_transport.index_errors == indexed_primary_errors &&
				primary_transport.kerning_calls == 9u && primary_transport.kerning_errors == 0 &&
				primary_transport.glyph_calls == indexed_primary_op9 &&
				primary_transport.successful_glyph_calls == 6u &&
				primary_transport.size_calls == resize_primary_set &&
				primary_transport.publish_calls == resize_primary_op5 &&
				primary_transport.render_calls == resize_primary_op4 &&
				primary_transport.successful_calls == text_primary_calls + 3u &&
				secondary_transport.index_calls == 0 && secondary_transport.index_errors == 0 &&
				secondary_transport.kerning_calls == 0 && secondary_transport.kerning_errors == 0 &&
				secondary_transport.glyph_calls == 0 && secondary_transport.publish_calls == 0 &&
				secondary_transport.render_calls == 0 && secondary_transport.size_calls == 0;
		}
	}

	/* Close both registered faces even when the benchmark failed. */
	const FT_Error primary_unbind = m2_x86_ft_unbind(&primary_binding);
	const FT_Error secondary_unbind = m2_x86_ft_unbind(&secondary_binding);
	request.op = M2_FT_DONE_FACE;
	request.flags = 0;
	request.face_handle = face_handle;
	request.arena_va = arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	status_out = UINT32_MAX;
	const uint32_t primary_close = m2_transport(&request, 0);
	const uint32_t primary_close_status = status_out;
	request.face_handle = second_handle;
	request.arena_va = second_arena_va;
	status_out = UINT32_MAX;
	const uint32_t secondary_close = m2_transport(&request, 0);
	const uint32_t secondary_close_status = status_out;
	int32_t library_close = -1;
	if (!primary_close && !primary_close_status && !secondary_close && !secondary_close_status) {
		struct m2_freetype_req_v1 close_library = lifecycle_request(M2_FT_DONE_LIBRARY, &status_out);
		close_library.lib_handle = lib_handle;
		library_close = lifecycle_call(&close_library, 0);
	}
	const int second_unmap = munmap(second_arena, M2_FREETYPE_ARENA_BYTES);
	const int primary_unmap = munmap(arena, M2_FREETYPE_ARENA_BYTES);
	if (bench_result || !bench_view_valid || !bench_counts_valid || text_result ||
	    !text_view_valid || !text_counts_valid || resize_result ||
	    !resize_view_valid || !resize_counts_valid || indexed_result ||
	    !indexed_view_valid || !indexed_counts_valid || kerning_result ||
	    !kerning_view_valid || !kerning_counts_valid || primary_unbind ||
	    secondary_unbind || primary_close || primary_close_status || secondary_close ||
	    secondary_close_status || library_close || second_unmap || primary_unmap) {
		fprintf(stderr, "KWFEX_M2_FREETYPE_FAIL check=bench_cleanup result=%d view=%d "
			"counts=%d text=%d/%d/%d resize=%d/%d/%d indexed=%d/%d/%d kerning=%d/%d/%d "
			"calls=%u op5=%u op4=%u set=%u op8=%u op9=%u index_errors=%u "
			"op10=%u kerning_errors=%u stage=%s status=%u "
			"unbind=%d,%d close=%u/%u,%u/%u library_close=%d unmap=%d,%d\n",
			bench_result, bench_view_valid, bench_counts_valid, text_result,
			text_view_valid, text_counts_valid, resize_result, resize_view_valid, resize_counts_valid,
			indexed_result, indexed_view_valid, indexed_counts_valid,
			kerning_result, kerning_view_valid, kerning_counts_valid,
			primary_transport.successful_calls, primary_transport.publish_calls,
			primary_transport.render_calls, primary_transport.size_calls,
			primary_transport.index_calls, primary_transport.glyph_calls, primary_transport.index_errors,
			primary_transport.kerning_calls, primary_transport.kerning_errors,
			primary_transport.last_stage ? primary_transport.last_stage : "entry",
			primary_transport.last_status, primary_unbind, secondary_unbind,
			primary_close, primary_close_status, secondary_close, secondary_close_status,
			library_close, second_unmap, primary_unmap);
		free(font);
		return 50;
	}
	/* The dual-face witness deliberately zeroed its source. Restore the
	 * original bytes for the independent standard lifecycle consumer. */
	uint8_t *restored_font = NULL;
	uint64_t restored_size = 0;
	if (read_font(&restored_font, &restored_size) || restored_size != font_size) {
		fprintf(stderr, "KWFEX_M2_FREETYPE_FAIL check=lifecycle_font\n");
		free(restored_font);
		free(font);
		return 50;
	}
	memcpy(font, restored_font, (size_t)font_size);
	free(restored_font);
	const int lifecycle_result = m2_ft_lifecycle(font, (size_t)font_size);
	free(font);
	if (lifecycle_result) {
		fprintf(stderr, "KWFEX_M2_FREETYPE_FAIL check=lifecycle result=%d\n", lifecycle_result);
		return 50;
	}
	fprintf(stderr,
		"KWFEX_M2_FREETYPE_BENCH_THUNK_PASS {\"mode\":\"%s\",\"primary_calls\":%u,"
		"\"primary_op5\":%u,\"primary_op4\":%u,\"secondary_calls\":%u,"
		"\"secondary_op5\":%u,\"secondary_op4\":%u,\"expected_calls\":%u,"
		"\"pixel_size\":%u,\"load_flags\":%ld,\"final_view_valid\":true,"
		"\"faces_unbound_and_closed\":true,\"arenas_released\":true}\n",
		M2_FT_THUNK_MODE, bench_primary_calls, bench_primary_op5,
		bench_primary_op4, bench_secondary_calls,
		bench_secondary_op5, bench_secondary_op4, expected_calls,
		M2_X86_FT_PPEM, (long)M2_X86_FT_LOAD_FLAGS);
	fprintf(stderr,
		"KWFEX_M2_FREETYPE_TEXT_THUNK_PASS calls=%u op5=%u op4=%u total_calls=%u\n",
		text_primary_calls - bench_primary_calls, text_primary_op5 - bench_primary_op5,
		text_primary_op4 - bench_primary_op4, text_primary_calls + bench_secondary_calls);
	fprintf(stderr, "KWFEX_M2_FREETYPE_RESIZE_THUNK_PASS set=%u op5=%u op4=%u\n",
		resize_primary_set, resize_primary_op5 - text_primary_op5, resize_primary_op4 - text_primary_op4);
	fprintf(stderr, "KWFEX_M2_FREETYPE_INDEX_THUNK_PASS op8=%u op9=%u errors=%u\n",
		indexed_primary_op8, indexed_primary_op9, indexed_primary_errors);
	fprintf(stderr, "KWFEX_M2_FREETYPE_KERN_THUNK_PASS op8=%u op10=%u errors=%u\n",
		primary_transport.index_calls - indexed_primary_op8, primary_transport.kerning_calls,
		primary_transport.index_errors - indexed_primary_errors + primary_transport.kerning_errors);
	fflush(stderr);
	sync();
	if (reboot(RB_POWER_OFF) != 0) {
		perror("KWFEX_M2_FREETYPE_POWER_OFF");
		return 53;
	}
	return 54;
#else
	const size_t multi_cap = 1048576u;
	uint8_t *multi_payload = malloc(multi_cap);
	if (multi_payload == NULL)
		return stop_with_error("multi_payload_alloc", 0, multi_cap, font, arena);
	size_t multi_used = 0;
	uint64_t multi_elapsed_ns = 0;
	uint32_t cached_reads = 0;
	struct m2_bitmap_storage bitmap_storage[M2_FREETYPE_MULTI_COUNT] = {{0}};
	uint32_t bitmap_addresses = 0, bitmap_reuses = 0, bitmap_size_changes = 0;
	uint64_t bitmap_total_bytes = 0;
	uint64_t multi_started_ns = monotonic_ns();
	for (uint32_t code = M2_FREETYPE_MULTI_FIRST;
	     code < M2_FREETYPE_MULTI_FIRST + M2_FREETYPE_MULTI_COUNT; ++code) {
		const uint64_t glyph_started_ns = monotonic_ns();
		const FT_Error error = m2_freetype_x86_consumer_load_char(
			primary_public, code, FT_LOAD_NO_BITMAP | FT_LOAD_RENDER);
		if (error != 0) {
			fprintf(stderr, "KWFEX_M2_FREETYPE_THUNK_ERROR stage=%s status=%u error=%d code=%u\n",
				primary_transport.last_stage ? primary_transport.last_stage : "entry",
				primary_transport.last_status, error, code);
			free(multi_payload);
			return stop_with_error("multi_thunk_load_char", (uint32_t)error, code,
					       font, arena);
		}
		/* Read the same cached public graph after the thunk returns. */
		const FT_FaceRec *multi_face = primary_face;
		const FT_GlyphSlotRec *multi_slot = primary_slot;
		++cached_reads;
		print_object_fields("multi", code, multi_face, multi_slot);
		const uint32_t bitmap_bytes = primary_transport.meta.byte_len;
		const uint8_t *bitmap = multi_slot->bitmap.buffer;
		const uint64_t bitmap_va = (uint64_t)(uintptr_t)bitmap;
		const int64_t pitch = multi_slot->bitmap.pitch;
		const uint64_t expected_bytes = (uint64_t)multi_slot->bitmap.rows *
			(uint64_t)(pitch < 0 ? -pitch : pitch);
		if (!bitmap || !bitmap_bytes || expected_bytes != bitmap_bytes ||
		    !contains_range(arena_va, M2_FREETYPE_ARENA_BYTES, bitmap, bitmap_bytes)) {
			free(multi_payload);
			return stop_with_error("multi_bitmap_span", bitmap_bytes,
					       expected_bytes, font, arena);
		}
		uint32_t storage_index = 0;
		while (storage_index < bitmap_addresses &&
		       bitmap_storage[storage_index].va != bitmap_va)
			++storage_index;
		const int reused = storage_index < bitmap_addresses;
		if (reused) {
			++bitmap_reuses;
			if (bitmap_storage[storage_index].last_bytes != bitmap_bytes)
				++bitmap_size_changes;
		} else {
			if (bitmap_addresses >= M2_FREETYPE_MULTI_COUNT) {
				free(multi_payload);
				return stop_with_error("multi_bitmap_addresses", bitmap_addresses,
						       M2_FREETYPE_MULTI_COUNT, font, arena);
			}
			bitmap_storage[storage_index].va = bitmap_va;
			++bitmap_addresses;
		}
		struct m2_bitmap_storage *storage = &bitmap_storage[storage_index];
		if (bitmap_bytes > storage->max_bytes)
			storage->max_bytes = bitmap_bytes;
		storage->last_bytes = bitmap_bytes;
		++storage->uses;
		bitmap_total_bytes += bitmap_bytes;
		char glyph_sha256[65];
		digest_hex(bitmap, bitmap_bytes, glyph_sha256);
		if (append_glyph_record(multi_payload, multi_cap, &multi_used,
					code, multi_slot, bitmap, bitmap_bytes) != 0) {
			free(multi_payload);
			return stop_with_error("multi_digest_capacity", multi_used,
					       multi_cap, font, arena);
		}
		const uint64_t glyph_elapsed_ns = monotonic_ns() - glyph_started_ns;
		multi_elapsed_ns += glyph_elapsed_ns;
		fprintf(stderr,
		"KWFEX_M2_FREETYPE_MULTI_GLYPH {\"code\":%u,\"face_va\":\"0x%llx\",\"slot_va\":\"0x%llx\",\"family_va\":\"0x%llx\",\"style_va\":\"0x%llx\",\"cached_face_slot_read\":true,\"bitmap_va\":\"0x%llx\",\"bitmap_capacity_observed\":%u,\"bitmap_reused\":%s,\"metrics\":{\"width\":%lld,\"height\":%lld,\"horiBearingX\":%lld,\"horiBearingY\":%lld,\"horiAdvance\":%lld,\"vertBearingX\":%lld,\"vertBearingY\":%lld,\"vertAdvance\":%lld},\"advance_x\":%lld,\"advance_y\":%lld,\"bitmap_width\":%u,\"bitmap_rows\":%u,\"bitmap_pitch\":%d,\"bitmap_left\":%d,\"bitmap_top\":%d,\"pixel_mode\":%u,\"bitmap_bytes\":%u,\"bitmap_sha256\":\"%s\",\"guest_slot_repair\":false,\"transparent_object_sharing\":true,\"bitmap_hex\":\"",
			code, (unsigned long long)(uintptr_t)multi_face,
			(unsigned long long)(uintptr_t)multi_slot,
			(unsigned long long)(uintptr_t)cached_family,
			(unsigned long long)(uintptr_t)cached_style,
			(unsigned long long)bitmap_va, storage->max_bytes,
			reused ? "true" : "false",
			(long long)multi_slot->metrics.width,
			(long long)multi_slot->metrics.height,
			(long long)multi_slot->metrics.horiBearingX,
			(long long)multi_slot->metrics.horiBearingY,
			(long long)multi_slot->metrics.horiAdvance,
			(long long)multi_slot->metrics.vertBearingX,
			(long long)multi_slot->metrics.vertBearingY,
			(long long)multi_slot->metrics.vertAdvance,
			(long long)multi_slot->advance.x,
			(long long)multi_slot->advance.y,
			multi_slot->bitmap.width, multi_slot->bitmap.rows,
			multi_slot->bitmap.pitch, multi_slot->bitmap_left,
			multi_slot->bitmap_top, (unsigned)multi_slot->bitmap.pixel_mode,
			bitmap_bytes, glyph_sha256);
		if (print_bitmap_hex(bitmap, bitmap_bytes) != 0) {
			free(multi_payload);
			return stop_with_error("multi_bitmap_hex", bitmap_bytes, 0,
					       font, arena);
		}
		fprintf(stderr, "\",\"elapsed_ns\":%llu}\n",
			(unsigned long long)glyph_elapsed_ns);
	}
	multi_elapsed_ns = monotonic_ns() - multi_started_ns;
	if (primary_transport.successful_calls != M2_FREETYPE_MULTI_COUNT ||
	    primary_transport.publish_calls != M2_FREETYPE_MULTI_COUNT ||
	    primary_transport.render_calls != M2_FT_RENDER_CALLS_PER_LOAD * M2_FREETYPE_MULTI_COUNT ||
	    secondary_transport.publish_calls || secondary_transport.render_calls) {
		free(multi_payload);
		return stop_with_error("thunk_call_counts", primary_transport.successful_calls,
				       M2_FREETYPE_MULTI_COUNT, font, arena);
	}
	uint64_t bitmap_observed_capacity = 0;
	uint32_t bitmap_peak_capacity = 0;
	for (uint32_t i = 0; i < bitmap_addresses; ++i) {
		bitmap_observed_capacity += bitmap_storage[i].max_bytes;
		if (bitmap_storage[i].max_bytes > bitmap_peak_capacity)
			bitmap_peak_capacity = bitmap_storage[i].max_bytes;
	}
	if (bitmap_addresses + bitmap_reuses != M2_FREETYPE_MULTI_COUNT ||
	    bitmap_reuses < M2_FREETYPE_MULTI_COUNT / 2u || !bitmap_size_changes) {
		free(multi_payload);
		return stop_with_error("multi_bitmap_reuse", bitmap_reuses,
				       M2_FREETYPE_MULTI_COUNT / 2u, font, arena);
	}
	char multi_sha256[65];
	digest_hex(multi_payload, multi_used, multi_sha256);
	fprintf(stderr,
		"KWFEX_M2_FREETYPE_MULTI_PASS {\"profile\":\"up64\",\"first_code\":33,\"last_code\":96,\"glyph_count\":64,\"cached_face_slot_reads\":%u,\"bitmap_distinct_addresses\":%u,\"bitmap_reuses\":%u,\"bitmap_size_changes_on_reuse\":%u,\"bitmap_published_bytes\":%llu,\"bitmap_observed_capacity_bytes\":%llu,\"bitmap_peak_observed_capacity\":%u,\"canonical_bytes\":%zu,\"combined_sha256\":\"%s\",\"elapsed_ns\":%llu,\"residentInstanceCreatesExpected\":1,\"residentInstanceReusesMinimum\":64,\"guest_slot_repair\":false,\"transparent_object_sharing\":true}\n",
		cached_reads, bitmap_addresses, bitmap_reuses, bitmap_size_changes,
		(unsigned long long)bitmap_total_bytes,
		(unsigned long long)bitmap_observed_capacity, bitmap_peak_capacity,
		multi_used, multi_sha256, (unsigned long long)multi_elapsed_ns);
	fflush(stderr);

	/* Fork while the published FreeType objects and bitmap remain shared. The
	 * child does not pre-touch the arena: its first thunk writes must take the
	 * Linux COW path. The parent's face, slot, and bitmap snapshots must remain
	 * byte-for-byte unchanged after the child renders a different glyph. */
	const struct FT_FaceRec_ *parent_face =
		primary_face;
	const struct FT_GlyphSlotRec_ *parent_slot = primary_slot;
	if (parent_face->glyph != parent_slot ||
	    parent_face->size != cached_size ||
	    !valid_published_size(arena_va, M2_FREETYPE_ARENA_BYTES, parent_face) ||
	    parent_face->family_name != cached_family ||
	    parent_face->style_name != cached_style) {
		free(multi_payload);
		return stop_with_error("cow_parent_slot", face_va, slot_va, font, arena);
	}
	const uint32_t parent_bitmap_bytes =
		(uint32_t)parent_slot->bitmap.rows *
		(uint32_t)(parent_slot->bitmap.pitch < 0
			? -parent_slot->bitmap.pitch : parent_slot->bitmap.pitch);
	uint8_t *parent_face_copy = malloc(sizeof(*parent_face));
	uint8_t *parent_slot_copy = malloc(sizeof(*parent_slot));
	FT_SizeRec parent_size_copy;
	uint8_t *parent_bitmap_copy = malloc(parent_bitmap_bytes ? parent_bitmap_bytes : 1u);
	if (!parent_face_copy || !parent_slot_copy || !parent_bitmap_copy) {
		free(parent_face_copy);
		free(parent_slot_copy);
		free(parent_bitmap_copy);
		free(multi_payload);
		return stop_with_error("cow_snapshot_alloc", 0, 1, font, arena);
	}
	memcpy(parent_face_copy, parent_face, sizeof(*parent_face));
	memcpy(parent_slot_copy, parent_slot, sizeof(*parent_slot));
	memcpy(&parent_size_copy, cached_size, sizeof(parent_size_copy));
	if (parent_bitmap_bytes != 0)
		memcpy(parent_bitmap_copy, parent_slot->bitmap.buffer, parent_bitmap_bytes);
	const pid_t child = fork();
	if (child == 0) {
		struct rusage before_faults;
		struct rusage after_faults;
		if (getrusage(RUSAGE_SELF, &before_faults) != 0)
			_exit(61);
		uint64_t child_face_va = 0;
		uint64_t child_slot_va = 0;
		const uint32_t child_cap = M2_FREETYPE_ARENA_BYTES;
		request.op = M2_FT_PUBLISH_FULL_X86_SLOT;
		request.char_code = (uint32_t)'B';
		request.arena_va = arena_va;
		request.arena_cap = child_cap;
		request.out_face_va_slot = (uint64_t)(uintptr_t)&child_face_va;
		request.out_slot_va_slot = (uint64_t)(uintptr_t)&child_slot_va;
		status_out = UINT32_MAX;
		status = m2_transport(&request, 0);
		/* The same arena publishes into the inherited full view. */
		if (status != 0 || status_out != 0 ||
		    child_face_va != primary_probe.face_va ||
		    child_slot_va != primary_probe.slot_va)
			_exit(63);
		struct m2_bitmap_meta_v1 child_meta = {0};
		request.op = M2_FT_RENDER_GLYPH;
		request.arena_va = arena_va;
		request.arena_cap = child_cap;
		request.out_bmp_meta_va = (uint64_t)(uintptr_t)&child_meta;
		status_out = UINT32_MAX;
		status = m2_transport(&request, 0);
		if (status != 0 || status_out != 0)
			_exit(64);
		if (getrusage(RUSAGE_SELF, &after_faults) != 0 ||
		    after_faults.ru_minflt <= before_faults.ru_minflt)
			_exit(65);
		const struct FT_FaceRec_ *child_face = NULL;
		const struct FT_GlyphSlotRec_ *child_slot = NULL;
		if (validate_published_slot(arena_va, child_cap, child_face_va,
					    child_slot_va, &child_meta,
					    &child_face, &child_slot) != 0 ||
		    child_face->size != cached_size ||
		    child_face->family_name != cached_family ||
		    child_face->style_name != cached_style)
			_exit(66);
		char child_sha256[65];
		digest_hex(child_slot->bitmap.buffer, child_meta.byte_len,
			   child_sha256);
		print_object_fields("cow", 'B', child_face, child_slot);
		fprintf(stderr,
		"KWFEX_M2_FREETYPE_COW_CHILD {\"code\":66,\"arena_va\":\"0x%llx\",\"arena_cap\":%u,\"face_va\":\"0x%llx\",\"slot_va\":\"0x%llx\",\"family_va\":\"0x%llx\",\"style_va\":\"0x%llx\",\"metrics\":{\"width\":%lld,\"height\":%lld,\"horiBearingX\":%lld,\"horiBearingY\":%lld,\"horiAdvance\":%lld,\"vertBearingX\":%lld,\"vertBearingY\":%lld,\"vertAdvance\":%lld},\"advance_x\":%lld,\"advance_y\":%lld,\"bitmap_width\":%u,\"bitmap_rows\":%u,\"bitmap_pitch\":%d,\"bitmap_left\":%d,\"bitmap_top\":%d,\"pixel_mode\":%u,\"bitmap_bytes\":%u,\"bitmap_sha256\":\"%s\",\"guest_slot_repair\":false,\"transparent_object_sharing\":true,\"cow_minor_fault_delta\":%ld,\"cow_fault_during_guest_write\":true,\"transparent_restart\":true}\n",
			(unsigned long long)arena_va, child_cap,
			(unsigned long long)child_face_va, (unsigned long long)child_slot_va,
			(unsigned long long)(uintptr_t)child_face->family_name,
			(unsigned long long)(uintptr_t)child_face->style_name,
			(long long)child_slot->metrics.width,
			(long long)child_slot->metrics.height,
			(long long)child_slot->metrics.horiBearingX,
			(long long)child_slot->metrics.horiBearingY,
			(long long)child_slot->metrics.horiAdvance,
			(long long)child_slot->metrics.vertBearingX,
			(long long)child_slot->metrics.vertBearingY,
			(long long)child_slot->metrics.vertAdvance,
			(long long)child_slot->advance.x,
			(long long)child_slot->advance.y,
			child_slot->bitmap.width, child_slot->bitmap.rows,
			child_slot->bitmap.pitch, child_slot->bitmap_left,
			child_slot->bitmap_top, (unsigned)child_slot->bitmap.pixel_mode,
			child_meta.byte_len, child_sha256,
			(long)(after_faults.ru_minflt - before_faults.ru_minflt));
		fflush(stderr);
		_exit(0);
	}
	if (child < 0) {
		free(parent_face_copy);
		free(parent_slot_copy);
		free(parent_bitmap_copy);
		free(multi_payload);
		return stop_with_error("cow_fork", (uint64_t)errno, 0, font, arena);
	}
	int child_wait_status = 0;
	if (waitpid(child, &child_wait_status, 0) != child ||
	    !WIFEXITED(child_wait_status) || WEXITSTATUS(child_wait_status) != 0) {
		free(parent_face_copy);
		free(parent_slot_copy);
		free(parent_bitmap_copy);
		free(multi_payload);
		return stop_with_error("cow_child", (uint64_t)child_wait_status, 0,
				       font, arena);
	}
	const int parent_unchanged =
		memcmp(parent_face_copy, parent_face, sizeof(*parent_face)) == 0 &&
		memcmp(parent_slot_copy, parent_slot, sizeof(*parent_slot)) == 0 &&
		memcmp(&parent_size_copy, cached_size, sizeof(parent_size_copy)) == 0 &&
		(parent_bitmap_bytes == 0 ||
		 memcmp(parent_bitmap_copy, parent_slot->bitmap.buffer,
			parent_bitmap_bytes) == 0);
	free(parent_face_copy);
	free(parent_slot_copy);
	free(parent_bitmap_copy);
	if (!parent_unchanged) {
		free(multi_payload);
		return stop_with_error("cow_parent_changed", face_va, slot_va,
				       font, arena);
	}
	fprintf(stderr,
		"KWFEX_M2_FREETYPE_COW_PASS child_code=66 parent_face_slot_bitmap_unchanged=1 parent_size_unchanged=1 linux_cow_store_resumed=1 cow_fault_during_guest_write=1 guest_slot_repair=false transparent_object_sharing=true liveLinuxIntegration=true\n");
	if (m2_x86_ft_unbind(&primary_binding) != 0) {
		free(multi_payload);
		return stop_with_error("thunk_unbind_primary", 0, 1, font, arena);
	}
	status_out = UINT32_MAX;
	request.op = M2_FT_DONE_FACE;
	status = m2_transport(&request, 0);
	if (status != 0 || status_out != 0) {
		free(multi_payload);
		return stop_with_error("multi_done_face", status, 0, font, arena);
	}

	/* Closing the first face must leave the second independently usable,
	 * while the original source is still overwritten. */
	char second_bitmap_after[65];
	digest_hex((const uint8_t *)(uintptr_t)second_probe.bitmap_va,
		   second_probe.bitmap_bytes, second_bitmap_after);
	if (memcmp(&second_face_copy, second_full_face, sizeof(second_face_copy)) ||
	    memcmp(&second_slot_copy, second_full_slot, sizeof(second_slot_copy)) ||
	    second_full_face->size != second_size ||
	    memcmp(&second_size_copy, second_size, sizeof(second_size_copy)) ||
	    strcmp(second_bitmap_after, second_probe.bitmap_sha256)) {
		free(multi_payload);
		return stop_with_error("secondary_changed_on_primary_close",
				       second_probe.bitmap_va, 0, font, arena);
	}
	struct m2_dual_glyph after_close = {0};
	if (m2_freetype_x86_consumer_load_char(secondary_public, 'C',
					      FT_LOAD_NO_BITMAP | FT_LOAD_RENDER) != 0 ||
	    capture_live_glyph(second_arena_va, 'C', second_probe.face_va,
			       second_probe.slot_va, &secondary_transport.meta,
			       &after_close) != 0 ||
	    after_close.face_va != second_probe.face_va ||
	    after_close.slot_va != second_probe.slot_va ||
	    second_full_face->size != second_size ||
	    after_close.family_va != second_probe.family_va ||
	    after_close.style_va != second_probe.style_va) {
		free(multi_payload);
		return stop_with_error("dual_secondary_after_close",
				       after_close.face_va, second_probe.face_va, font, arena);
	}
	print_dual_glyph("secondary_after_primary_close", 'C', &after_close);
	fflush(stderr);
	/* A new source is needed for the separate cold-output test. */
	free(font);
	font = NULL;
	uint64_t new_font_size = 0;
	if (read_font(&font, &new_font_size) != 0 || new_font_size != font_size) {
		free(multi_payload);
		return stop_with_error("dual_reload_font", new_font_size, font_size,
				       font, arena);
	}
	face_ret.font_va = (uint64_t)(uintptr_t)font;
	request.font_va = (uint64_t)(uintptr_t)font;

	/* Open a new face after fork with an untouched output page. The first
	 * actual face publication must fault on that page, resume at the same
	 * transport instruction, and finish without pre-touching the arena. */
	const pid_t cold_child = fork();
	if (cold_child < 0) {
		free(multi_payload);
		return stop_with_error("cold_output_fork", errno, 0, font, arena);
	}
	if (cold_child == 0) {
		uint8_t *cold_page = mmap(NULL, M2_FREETYPE_PAGE_BYTES,
					  PROT_READ | PROT_WRITE,
					  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (cold_page == MAP_FAILED)
			_exit(67);
		uint64_t cold_handle = 0;
		uint64_t cold_face_va = 0;
		packed_args.library_handle = lib_handle;
		packed_args.ret_va = (uint64_t)(uintptr_t)&face_ret;
		packed_args.generic_va = (uint64_t)(uintptr_t)&generic;
		packed_args.face_out_va = (uint64_t)(uintptr_t)&face_input;
		request.op = M2_FT_NEW_MEMORY_FACE;
		request.flags = 0;
		request.arena_va = (uint64_t)(uintptr_t)cold_page;
		request.arena_cap = M2_FREETYPE_PAGE_BYTES;
		request.out_handle_va = (uint64_t)(uintptr_t)&cold_handle;
		request.out_face_va_slot = (uint64_t)(uintptr_t)&cold_face_va;
		status_out = UINT32_MAX;
		status = m2_transport(&request, (uint64_t)(uintptr_t)&packed_args);
		if (status != 0 || status_out != 0 || cold_handle == 0 ||
		    cold_face_va != (uint64_t)(uintptr_t)cold_page)
			_exit(68);
		request.op = M2_FT_DONE_FACE;
		request.face_handle = cold_handle;
		status_out = UINT32_MAX;
		status = m2_transport(&request, 0);
		if (status != 0 || status_out != 0)
			_exit(69);
		fprintf(stderr,
			"KWFEX_M2_FREETYPE_COLD_OUTPUT {\"arena_va\":\"0x%llx\",\"face_va\":\"0x%llx\",\"fork_child\":true,\"untouched_before_op2\":true,\"face_closed\":true}\n",
			(unsigned long long)(uintptr_t)cold_page,
			(unsigned long long)cold_face_va);
		fflush(stderr);
		if (munmap(cold_page, M2_FREETYPE_PAGE_BYTES) != 0)
			_exit(70);
		_exit(0);
	}
	int cold_wait_status = 0;
	pid_t cold_waited;
	do {
		cold_waited = waitpid(cold_child, &cold_wait_status, 0);
	} while (cold_waited < 0 && errno == EINTR);
	if (cold_waited != cold_child || !WIFEXITED(cold_wait_status) ||
	    WEXITSTATUS(cold_wait_status) != 0) {
		free(multi_payload);
		return stop_with_error("cold_output_child", (unsigned)cold_wait_status,
				       0, font, arena);
	}

	/* Read-only and executable-code output targets are separate negative cases.
	 * The bridge preflights the complete destination before any guest byte is
	 * committed; the code-page host witness also checks the live TLB marker. */
	request.face_handle = second_handle;

	uint8_t *read_only_page = mmap(NULL, M2_FREETYPE_PAGE_BYTES,
					PROT_READ | PROT_WRITE,
					MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (read_only_page == MAP_FAILED)
		return stop_with_error("read_only_mmap", errno, 0, font, arena);
	memset(read_only_page, 0xa5, M2_FREETYPE_PAGE_BYTES);
	if (mprotect(read_only_page, M2_FREETYPE_PAGE_BYTES, PROT_READ) != 0)
		return stop_with_error("read_only_mprotect", errno, 0, font, arena);
	request.op = M2_FT_RENDER_GLYPH;
	request.pixel_size = 32;
	request.char_code = (uint32_t)'A';
	request.flags = M2_FREETYPE_FLAG_READ_ONLY_PROBE;
	request.arena_va = (uint64_t)(uintptr_t)read_only_page;
	request.arena_cap = M2_FREETYPE_PAGE_BYTES;
	request.out_bmp_meta_va = (uint64_t)(uintptr_t)&bitmap_meta;
	const pid_t read_only_child = fork();
	if (read_only_child < 0)
		return stop_with_error("read_only_fork", errno, 0, font, arena);
	if (read_only_child == 0) {
		status_out = UINT32_MAX;
		status = m2_transport(&request, 0);
		_exit(status == 0 ? 0 : 1);
	}
	int read_only_wait_status = 0;
	pid_t read_only_waited;
	do {
		read_only_waited = waitpid(read_only_child, &read_only_wait_status, 0);
	} while (read_only_waited < 0 && errno == EINTR);
	const int read_only_child_sigsegv =
		read_only_waited == read_only_child &&
		WIFSIGNALED(read_only_wait_status) &&
		WTERMSIG(read_only_wait_status) == SIGSEGV;
	uint32_t read_only_mutated = 0;
	for (uint32_t i = 0; i < M2_FREETYPE_PAGE_BYTES; ++i)
		if (read_only_page[i] != 0xa5u)
			read_only_mutated = 1;
	if (!read_only_child_sigsegv || read_only_mutated != 0)
		return stop_with_error("read_only_preflight",
				       (uint64_t)(unsigned)read_only_wait_status,
				       SIGSEGV,
				       font, arena);

	uint8_t *code_page = mmap(NULL, M2_FREETYPE_PAGE_BYTES,
				   PROT_READ | PROT_WRITE,
				   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (code_page == MAP_FAILED)
		return stop_with_error("code_page_mmap", errno, 0, font, arena);
	if (mprotect(code_page, M2_FREETYPE_PAGE_BYTES,
		     PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
		return stop_with_error("code_page_mprotect", errno, 0, font, arena);
	memset(code_page, 0x5a, M2_FREETYPE_PAGE_BYTES);
	code_page[0] = 0xc3u;
	code_page[8] = 0xb8u;
	code_page[9] = 0x11u;
	code_page[10] = 0;
	code_page[11] = 0;
	code_page[12] = 0;
	code_page[13] = 0xc3u;
	__builtin___clear_cache((char *)(void *)code_page,
				(char *)(void *)(code_page + 14u));
	typedef uint32_t (*m2_code_fn_t)(void);
	m2_code_fn_t volatile code_fn =
		(m2_code_fn_t)(uintptr_t)(code_page + 8u);
	if (code_fn() != UINT32_C(0x11))
		return stop_with_error("code_page_initial_exec", code_fn(), 0x11,
				       font, arena);
	uint8_t code_page_copy[M2_FREETYPE_PAGE_BYTES];
	memcpy(code_page_copy, code_page, sizeof(code_page_copy));
	request.op = M2_FT_RENDER_GLYPH;
	request.flags = M2_FREETYPE_FLAG_CODE_PAGE_PROBE;
	request.arena_va = (uint64_t)(uintptr_t)code_page;
	request.arena_cap = M2_FREETYPE_PAGE_BYTES;
	request.out_bmp_meta_va = (uint64_t)(uintptr_t)&bitmap_meta;
	status_out = UINT32_MAX;
	status = m2_transport(&request, 0);
	const int code_page_mutated =
		memcmp(code_page_copy, code_page, sizeof(code_page_copy)) != 0;
	const uint32_t code_page_after_result = code_fn();
	if (status == 0 || code_page_mutated ||
	    code_page_after_result != UINT32_C(0x11))
		return stop_with_error("code_page_preflight", status,
				       code_page_after_result, font, arena);
	fprintf(stderr,
		"KWFEX_M2_FREETYPE_PROTECT_PASS ro_rejected=1 ro_child_sigsegv=%u ro_mutated=%u code_flag_rejected=1 code_mutated=%u code_result_before=17 code_result_after=%u liveLinuxIntegration=true\n",
		read_only_child_sigsegv, read_only_mutated, code_page_mutated,
		code_page_after_result);
	fflush(stderr);
	if (munmap(read_only_page, M2_FREETYPE_PAGE_BYTES) != 0 ||
	    munmap(code_page, M2_FREETYPE_PAGE_BYTES) != 0) {
		free(multi_payload);
		return stop_with_error("protection_unmap", errno, 0, font, arena);
	}
	if (secondary_transport.successful_calls != 1 ||
	    secondary_transport.publish_calls != 1 ||
	    secondary_transport.render_calls != M2_FT_RENDER_CALLS_PER_LOAD ||
	    m2_x86_ft_unbind(&secondary_binding) != 0) {
		free(multi_payload);
		return stop_with_error("thunk_unbind_secondary", secondary_transport.successful_calls,
				       1, font, arena);
	}
	request.op = M2_FT_DONE_FACE;
	request.flags = 0;
	status_out = UINT32_MAX;
	status = m2_transport(&request, 0);
	if (status != 0 || status_out != 0) {
		free(multi_payload);
		return stop_with_error("protection_done_face", status, 0, font, arena);
	}
	fprintf(stderr,
		"KWFEX_M2_FREETYPE_THUNK_PASS {\"mode\":\"%s\",\"primary_calls\":%u,\"primary_op5\":%u,"
		"\"primary_op4\":%u,\"secondary_calls\":%u,\"secondary_op5\":%u,"
		"\"secondary_op4\":%u,\"load_flags\":%ld,\"pixel_size\":%u,"
		"\"pixel_mode\":\"gray\",\"unknown_face_rejected\":true,"
		"\"unsupported_flags_rejected\":true,\"x86_fallback\":false,"
		"\"per_glyph_timing_boundary\":\"external_consumer_FT_Load_Char+validation+object_logging+digest+canonical\","
		"\"total_timing_boundary\":\"64_glyph_loop_including_logging\"}\n",
		M2_FT_THUNK_MODE, primary_transport.successful_calls, primary_transport.publish_calls,
		primary_transport.render_calls, secondary_transport.successful_calls,
		secondary_transport.publish_calls, secondary_transport.render_calls,
		(long)M2_X86_FT_LOAD_FLAGS, M2_X86_FT_PPEM);
	fprintf(stderr,
		"KWFEX_M2_FREETYPE_DUAL_PASS {\"primary_handle\":\"0x%llx\","
		"\"primary_record\":\"0x%llx\",\"secondary_record\":\"0x%llx\","
		"\"secondary_handle\":\"0x%llx\",\"primary_arena\":\"0x%llx\","
		"\"secondary_arena\":\"0x%llx\",\"arena_bytes\":%u,"
		"\"source_va\":\"0x%llx\",\"source_bytes\":%llu,"
		"\"source_zeroed\":true,\"primary_unchanged\":true,"
		"\"primary_closed\":true,\"secondary_after_primary_close\":true,"
		"\"secondary_view_stable\":true,"
		"\"secondary_closed\":true,\"guest_slot_repair\":false}\n",
		(unsigned long long)face_handle, (unsigned long long)primary_record,
		(unsigned long long)second_face_va, (unsigned long long)second_handle,
		(unsigned long long)arena_va, (unsigned long long)second_arena_va,
		M2_FREETYPE_ARENA_BYTES, (unsigned long long)source_va,
		(unsigned long long)font_size);
	fflush(stderr);
	free(multi_payload);
	if (munmap(second_arena, M2_FREETYPE_ARENA_BYTES) != 0) {
		perror("KWFEX_M2_FREETYPE_SECOND_UNMAP");
		free(font);
		return 51;
	}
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
#endif
}
#endif
