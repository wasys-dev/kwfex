/* SPDX-License-Identifier: MIT */
/* Compare independent TTC faces opened from a file and from memory. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_SYSTEM_H

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { CANVAS = 128, PIXELS = 48 };
struct image {
	uint64_t hash;
	size_t ink;
};
struct stream_view {
	FT_Stream stream;
	const FT_Byte *base;
	unsigned long size;
	FT_Stream_IoFunc read;
};

/* Hash a common baseline and canvas so different bearings and shapes count. */
static int render(FT_Face face, struct image *image)
{
	unsigned char canvas[CANVAS * CANVAS] = {0};
	if (FT_Load_Char(face, 'A', FT_LOAD_RENDER) ||
	    !face->glyph || face->glyph->format != FT_GLYPH_FORMAT_BITMAP) return 0;
	FT_Bitmap *bitmap = &face->glyph->bitmap;
	if (!bitmap->buffer || !bitmap->width || !bitmap->rows || bitmap->pixel_mode != FT_PIXEL_MODE_GRAY ||
	    bitmap->num_grays != 256 || bitmap->pitch <= 0 ||
	    bitmap->width > (unsigned)bitmap->pitch || bitmap->width > CANVAS || bitmap->rows > CANVAS)
		return 0;
	int left = 32 + face->glyph->bitmap_left, top = 80 - face->glyph->bitmap_top;
	if (left < 0 || top < 0 || left > CANVAS - (int)bitmap->width ||
	    top > CANVAS - (int)bitmap->rows) return 0;
	image->ink = 0;
	for (unsigned y = 0; y < bitmap->rows; ++y)
		for (unsigned x = 0; x < bitmap->width; ++x) {
			unsigned char pixel = bitmap->buffer[(size_t)y * (unsigned)bitmap->pitch + x];
			canvas[(size_t)(top + (int)y) * CANVAS + (unsigned)(left + (int)x)] = pixel;
			image->ink += pixel != 0;
		}
	image->hash = UINT64_C(14695981039346656037);
	for (size_t i = 0; i < sizeof(canvas); ++i)
		image->hash = (image->hash ^ canvas[i]) * UINT64_C(1099511628211);
	return image->ink != 0;
}

static int same_image(const struct image *a, const struct image *b)
{
	return a->ink == b->ink && a->hash == b->hash;
}

static int face_is(FT_Face face, FT_Long index, const char *family)
{
	return face && face->num_faces == 2 && face->face_index == index &&
	       face->family_name && !strcmp(face->family_name, family);
}

/* Some providers expose no public streams. When present, a memory stream
 * must expose the complete input; file streams may instead use a callback. */
static int capture_stream(FT_Face face, struct stream_view *view,
			  const unsigned char *bytes, size_t length, int memory)
{
	FT_Stream stream = face->stream;
	memset(view, 0, sizeof(*view));
	if (!stream) return 1;
	if (stream->size != length || (memory && stream->read) ||
	    (!stream->read && (!stream->base || memcmp(stream->base, bytes, length)))) return 0;
	view->stream = stream;
	/* FT_Stream_EnterFrame/ExitFrame reuse base as temporary storage
	 * on callback streams. Only memory streams own a stable byte view. */
	view->base = stream->read ? NULL : stream->base;
	view->size = stream->size;
	view->read = stream->read;
	return 1;
}

static int same_stream(FT_Face face, const struct stream_view *expected,
		       const unsigned char *bytes, size_t length, int memory)
{
	struct stream_view actual;
	return capture_stream(face, &actual, bytes, length, memory) &&
	       actual.stream == expected->stream && actual.base == expected->base &&
	       actual.size == expected->size && actual.read == expected->read;
}

static int close_face(FT_Face *face)
{
	if (!*face) return 1;
	if (FT_Done_Face(*face)) return 0;
	*face = NULL;
	return 1;
}

#define FAIL(stage) do { fprintf(stderr, "KWFEX_FT_COLLECTION_ERROR stage=%s\n", stage); goto done; } while (0)

int main(void)
{
	FILE *file = NULL;
	unsigned char *bytes = NULL;
	FT_Library library = NULL;
	FT_Face file0 = NULL, file1 = NULL, memory1 = NULL, bad_file = NULL, bad_memory = NULL;
	struct image image0 = {0}, image1 = {0}, memory_image = {0}, check = {0};
	struct stream_view streams[3];
	unsigned views = 0, memory_views = 0;
	FT_Error file_error = 0, memory_error = 0;
	long length = 0;
	int rc = 1;

	file = fopen("/Faces.ttc", "rb");
	if (!file || fseek(file, 0, SEEK_END) || (length = ftell(file)) <= 0 ||
	    length > 16 * 1024 * 1024 || fseek(file, 0, SEEK_SET)) FAIL("file");
	bytes = malloc((size_t)length);
	if (!bytes || fread(bytes, 1, (size_t)length, file) != (size_t)length) FAIL("read");
	if (fclose(file)) { file = NULL; FAIL("close_file"); }
	file = NULL;
	if (FT_Init_FreeType(&library) ||
	    FT_New_Face(library, "/Faces.ttc", 0, &file0) ||
	    FT_New_Face(library, "/Faces.ttc", 1, &file1) ||
	    FT_New_Memory_Face(library, bytes, (FT_Long)length, 1, &memory1)) FAIL("open");
	if (file0 == file1 || file0 == memory1 || file1 == memory1 ||
	    !face_is(file0, 0, "DejaVu Serif") || !face_is(file1, 1, "DejaVu Sans Mono") ||
	    !face_is(memory1, 1, "DejaVu Sans Mono")) FAIL("face_identity");
	if (!capture_stream(file0, &streams[0], bytes, (size_t)length, 0) ||
	    !capture_stream(file1, &streams[1], bytes, (size_t)length, 0) ||
	    !capture_stream(memory1, &streams[2], bytes, (size_t)length, 1)) FAIL("stream_content");
	for (unsigned i = 0; i < 3; ++i) {
		views += streams[i].stream != NULL;
		memory_views += streams[i].stream && !streams[i].read;
	}
	if ((views != 0 && views != 3) ||
	    (views && (streams[0].stream == streams[1].stream || streams[0].stream == streams[2].stream ||
	               streams[1].stream == streams[2].stream))) FAIL("stream_identity");
	if (FT_Set_Pixel_Sizes(file0, 0, PIXELS) || FT_Set_Pixel_Sizes(file1, 0, PIXELS) ||
	    FT_Set_Pixel_Sizes(memory1, 0, PIXELS) ||
	    !render(file0, &image0) || !render(file1, &image1) || !render(memory1, &memory_image) ||
	    image0.hash == image1.hash || !same_image(&image1, &memory_image)) FAIL("render");
	if (!same_stream(file0, &streams[0], bytes, (size_t)length, 0) ||
	    !same_stream(file1, &streams[1], bytes, (size_t)length, 0) ||
	    !same_stream(memory1, &streams[2], bytes, (size_t)length, 1)) FAIL("stream_after_render");

	/* Closing one instance must not alter either of the surviving faces. */
	if (!close_face(&file1) || !same_stream(file0, &streams[0], bytes, (size_t)length, 0) ||
	    !same_stream(memory1, &streams[2], bytes, (size_t)length, 1) ||
	    !render(memory1, &check) || !same_image(&memory_image, &check) ||
	    !same_stream(memory1, &streams[2], bytes, (size_t)length, 1) ||
	    !close_face(&memory1) || !same_stream(file0, &streams[0], bytes, (size_t)length, 0) ||
	    !render(file0, &check) || !same_image(&image0, &check) ||
	    !same_stream(file0, &streams[0], bytes, (size_t)length, 0)) FAIL("close_isolation");
	FT_Long outside = file0->num_faces;
	file_error = FT_New_Face(library, "/Faces.ttc", outside, &bad_file);
	memory_error = FT_New_Memory_Face(library, bytes, (FT_Long)length, outside, &bad_memory);
	if (!file_error || !memory_error || bad_file || bad_memory ||
	    !same_stream(file0, &streams[0], bytes, (size_t)length, 0) ||
	    !render(file0, &check) || !same_image(&image0, &check) ||
	    !same_stream(file0, &streams[0], bytes, (size_t)length, 0)) FAIL("out_of_range");
	if (!close_face(&file0)) FAIL("close_face");
	rc = 0;
done:
	/* A failed open must not cause a duplicate close if it returned an alias. */
	if (file1 == file0) file1 = NULL;
	if (memory1 == file0 || memory1 == file1) memory1 = NULL;
	if (bad_file == file0 || bad_file == file1 || bad_file == memory1) bad_file = NULL;
	if (bad_memory == file0 || bad_memory == file1 || bad_memory == memory1 || bad_memory == bad_file)
		bad_memory = NULL;
	if (!close_face(&bad_file)) rc = 1;
	if (!close_face(&bad_memory)) rc = 1;
	if (!close_face(&memory1)) rc = 1;
	if (!close_face(&file1)) rc = 1;
	if (!close_face(&file0)) rc = 1;
	if (library && FT_Done_FreeType(library)) rc = 1;
	if (file && fclose(file)) rc = 1;
	free(bytes);
	if (rc) {
		fprintf(stderr, "KWFEX_FT_COLLECTION_ERROR stage=cleanup_or_failure\n");
		return rc;
	}
	printf("KWFEX_FT_COLLECTION {\"faces\":2,\"family0\":\"DejaVu Serif\",\"family1\":\"DejaVu Sans Mono\","
	       "\"memoryFamily1\":\"DejaVu Sans Mono\",\"hash0\":\"%016" PRIx64 "\","
	       "\"hash1\":\"%016" PRIx64 "\",\"memoryHash1\":\"%016" PRIx64 "\","
	       "\"ink0\":%zu,\"ink1\":%zu,\"memoryInk1\":%zu,\"fileError\":%d,\"memoryError\":%d}\n",
	       image0.hash, image1.hash, memory_image.hash, image0.ink, image1.ink, memory_image.ink,
	       (int)file_error, (int)memory_error);
	printf("KWFEX_FT_COLLECTION_STREAM {\"views\":%u,\"memoryViews\":%u}\n", views, memory_views);
	return 0;
}
