/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/* Exercise independent FreeType lifetimes across fork and repeated dlclose. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_ERRORS_H

#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { CANVAS = 128, RELOADS = 17, GETPID_CALLS = 2048, GETPID_ROUNDS = 5 };
struct ft_api {
	void *handle;
	__typeof__(&FT_Init_FreeType) init;
	__typeof__(&FT_Done_FreeType) done;
	__typeof__(&FT_New_Face) new_face;
	__typeof__(&FT_Reference_Face) reference_face;
	__typeof__(&FT_Done_Face) done_face;
	__typeof__(&FT_Set_Pixel_Sizes) set_size;
	__typeof__(&FT_Load_Char) load_char;
};

/* Send the pixels as well as the hash over the pipe, so equality is exact. */
struct sample {
	uint64_t hash, ink;
	int32_t width, rows, left, top;
	unsigned char pixels[CANVAS * CANVAS];
};
struct child_report {
	struct sample sample;
	unsigned libraries;
	unsigned inherited_reference_visible;
};

static void report_error(const char *stage)
{
	fprintf(stderr, "KWFEX_FT_SCOPES_ERROR stage=%s\n", stage);
}

static int monotonic_ns(uint64_t *out)
{
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t) || t.tv_sec < 0 || t.tv_nsec < 0 ||
	    t.tv_nsec >= 1000000000L ||
	    (uint64_t)t.tv_sec > (UINT64_MAX - (uint64_t)t.tv_nsec) / UINT64_C(1000000000))
		return 0;
	*out = (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
	return 1;
}

/* Measure the same libc getpid call used by the scoped DSO. Each sample is
 * the total for GETPID_CALLS checked calls; discard the first warmup round. */
static int measure_getpid(uint64_t samples[GETPID_ROUNDS])
{
	const pid_t expected = getpid();
	if (expected <= 0) { report_error("getpid_expected"); return 0; }
	for (unsigned round = 0; round <= GETPID_ROUNDS; ++round) {
		uint64_t start, end;
		if (!monotonic_ns(&start)) { report_error("getpid_clock"); return 0; }
		for (unsigned i = 0; i < GETPID_CALLS; ++i)
			if (getpid() != expected) { report_error("getpid_mismatch"); return 0; }
		if (!monotonic_ns(&end) || end <= start) { report_error("getpid_clock"); return 0; }
		if (round) samples[round - 1] = end - start;
	}
	return 1;
}

static int open_api(struct ft_api *api)
{
	memset(api, 0, sizeof(*api));
	api->handle = dlopen("libfreetype.so.6", RTLD_NOW | RTLD_LOCAL);
	if (!api->handle) {
		fprintf(stderr, "KWFEX_FT_SCOPES_ERROR stage=dlopen detail=%s\n", dlerror());
		return 0;
	}
#define BIND(field, name) do { \
	void *symbol = dlsym(api->handle, #name); \
	_Static_assert(sizeof(api->field) == sizeof(symbol), "dlsym pointer size"); \
	if (!symbol) { \
		fprintf(stderr, "KWFEX_FT_SCOPES_ERROR stage=dlsym symbol=%s\n", #name); \
		(void)dlclose(api->handle); api->handle = NULL; return 0; \
	} \
	memcpy(&api->field, &symbol, sizeof(symbol)); \
} while (0)
	BIND(init, FT_Init_FreeType);
	BIND(done, FT_Done_FreeType);
	BIND(new_face, FT_New_Face);
	BIND(reference_face, FT_Reference_Face);
	BIND(done_face, FT_Done_Face);
	BIND(set_size, FT_Set_Pixel_Sizes);
	BIND(load_char, FT_Load_Char);
#undef BIND
	return 1;
}

static int close_api(struct ft_api *api, int check_unloaded)
{
	if (!api->handle) return 1;
	void *handle = api->handle;
	api->handle = NULL;
	if (dlclose(handle)) {
		report_error("dlclose");
		return 0;
	}
	if (check_unloaded) {
		void *loaded = dlopen("libfreetype.so.6", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
		if (loaded) {
			(void)dlclose(loaded);
			report_error("dso_still_loaded");
			return 0;
		}
		(void)dlerror();
	}
	return 1;
}

static int open_objects(const struct ft_api *api, FT_Library *library, FT_Face *face)
{
	if (api->init(library)) return 0;
	if (api->new_face(*library, "/DejaVuSans.ttf", 0, face)) return 0;
	return !api->set_size(*face, 0, 48);
}

static int close_objects(const struct ft_api *api, FT_Library *library, FT_Face *face)
{
	int ok = 1;
	if (*face) {
		if (api->done_face(*face)) ok = 0;
		*face = NULL;
	}
	if (*library) {
		if (api->done(*library)) ok = 0;
		*library = NULL;
	}
	return ok;
}

static int render(const struct ft_api *api, FT_Face face, struct sample *out)
{
	if (api->load_char(face, 'W', FT_LOAD_RENDER) || !face->glyph ||
	    face->glyph->format != FT_GLYPH_FORMAT_BITMAP) return 0;
	const FT_Bitmap *bitmap = &face->glyph->bitmap;
	if (!bitmap->buffer || !bitmap->width || !bitmap->rows ||
	    bitmap->pixel_mode != FT_PIXEL_MODE_GRAY || bitmap->num_grays != 256 ||
	    bitmap->pitch <= 0 || bitmap->width > (unsigned)bitmap->pitch ||
	    bitmap->width > CANVAS || bitmap->rows > CANVAS ||
	    face->glyph->bitmap_left < -32 || face->glyph->bitmap_left > CANVAS - 32 ||
	    face->glyph->bitmap_top > 80 || face->glyph->bitmap_top < 80 - CANVAS) return 0;
	memset(out, 0, sizeof(*out));
	out->width = (int32_t)bitmap->width;
	out->rows = (int32_t)bitmap->rows;
	out->left = face->glyph->bitmap_left;
	out->top = face->glyph->bitmap_top;
	int x0 = 32 + out->left, y0 = 80 - out->top;
	if (x0 > CANVAS - out->width || y0 > CANVAS - out->rows) return 0;
	for (unsigned y = 0; y < bitmap->rows; ++y)
		for (unsigned x = 0; x < bitmap->width; ++x) {
			unsigned char pixel = bitmap->buffer[(size_t)y * (unsigned)bitmap->pitch + x];
			out->pixels[(size_t)(y0 + (int)y) * CANVAS + (unsigned)(x0 + (int)x)] = pixel;
			out->ink += pixel != 0;
		}
	out->hash = UINT64_C(14695981039346656037);
	for (size_t i = 0; i < sizeof(out->pixels); ++i)
		out->hash = (out->hash ^ out->pixels[i]) * UINT64_C(1099511628211);
	return out->ink != 0;
}

static int same_sample(const struct sample *a, const struct sample *b)
{
	return a->width == b->width && a->rows == b->rows && a->left == b->left &&
	       a->top == b->top && a->ink == b->ink && a->hash == b->hash &&
	       !memcmp(a->pixels, b->pixels, sizeof(a->pixels));
}

static int transfer(int fd, void *buffer, size_t bytes, int writing)
{
	unsigned char *p = buffer;
	while (bytes) {
		ssize_t n = writing ? write(fd, p, bytes) : read(fd, p, bytes);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return 0;
		p += (size_t)n;
		bytes -= (size_t)n;
	}
	return 1;
}

/* Probe the inherited face's reference ownership before opening a child
 * library. Native FreeType permits it; the scoped provider rejects it. Balance
 * the reference if the native implementation accepted it. */
static void run_child(int output, const struct ft_api *inherited_api, FT_Face inherited_face)
{
	struct ft_api api = {0};
	FT_Library library = NULL;
	FT_Face face = NULL;
	struct child_report report = {0};
	FT_Error error = inherited_api->reference_face(inherited_face);
	int ok = error == 0 || error == FT_Err_Invalid_Face_Handle;
	if (!error) {
		report.inherited_reference_visible = 1;
		if (inherited_api->done_face(inherited_face)) ok = 0;
	}
	if (ok) ok = open_api(&api);
	if (ok) {
		ok = open_objects(&api, &library, &face);
		if (ok) {
			report.libraries = 1;
			ok = render(&api, face, &report.sample);
		}
		if (!close_objects(&api, &library, &face)) ok = 0;
		if (!close_api(&api, 0)) ok = 0; /* Inherited dlopen reference remains. */
	}
	if (ok && !transfer(output, &report, sizeof(report), 1)) ok = 0;
	(void)close(output);
	_exit(ok ? 0 : 1);
}

int main(void)
{
	struct ft_api api = {0};
	FT_Library library = NULL;
	FT_Face face = NULL;
	struct sample baseline, current;
	struct child_report child = {0};
	uint64_t getpid_ns[GETPID_ROUNDS] = {0};
	unsigned libraries = 0, reloads = 0, face_references = 0;
	int pipes[2] = {-1, -1}, child_exit = -1, rc = 1;
	if (setenv("KWFEX_FT_SCOPED", "1", 1)) { report_error("setenv"); return 1; }
	if (!open_api(&api)) goto done;
	if (!open_objects(&api, &library, &face)) { report_error("parent_open"); goto done; }
	++libraries;
	/* The partial release must leave the original face usable for rendering. */
	if (api.reference_face(face)) { report_error("reference"); goto done; }
	++face_references;
	if (api.done_face(face)) { report_error("release_partial"); goto done; }
	if (!render(&api, face, &baseline)) { report_error("parent_render"); goto done; }
	if (!measure_getpid(getpid_ns)) goto done;
	if (pipe(pipes)) { report_error("pipe"); goto done; }
	pid_t pid = fork();
	if (pid < 0) { report_error("fork"); goto done; }
	if (!pid) {
		(void)close(pipes[0]);
		run_child(pipes[1], &api, face);
	}
	(void)close(pipes[1]);
	pipes[1] = -1;
	int received = transfer(pipes[0], &child, sizeof(child), 0);
	(void)close(pipes[0]);
	pipes[0] = -1;
	int status;
	pid_t waited;
	do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
	if (waited != pid || !WIFEXITED(status)) { report_error("wait_child"); goto done; }
	child_exit = WEXITSTATUS(status);
	if (!received || child_exit || child.libraries != 1 || !same_sample(&baseline, &child.sample)) {
		report_error("child_result");
		goto done;
	}
	libraries += child.libraries;
	if (!render(&api, face, &current) || !same_sample(&baseline, &current)) {
		report_error("parent_after_child");
		goto done;
	}
	if (!close_objects(&api, &library, &face) || !close_api(&api, 1)) {
		report_error("parent_close");
		goto done;
	}
	for (unsigned i = 0; i < RELOADS; ++i) {
		if (!open_api(&api)) goto done;
		if (!open_objects(&api, &library, &face)) { report_error("reload_open"); goto done; }
		++libraries;
		if (!render(&api, face, &current) || !same_sample(&baseline, &current)) {
			report_error("reload_render");
			goto done;
		}
		/* The final library close owns the face even with an extra reference.
		 * Do not release that reference or use the face after Done_FreeType. */
		if (i == RELOADS - 1) {
			if (api.reference_face(face)) { report_error("reload_reference"); goto done; }
			++face_references;
			if (api.done(library)) { report_error("forced_library_close"); goto done; }
			library = NULL;
			face = NULL;
		}
		if (!close_objects(&api, &library, &face) || !close_api(&api, 1)) {
			report_error("reload_close");
			goto done;
		}
		++reloads;
	}
	if (libraries != 19 || reloads != RELOADS || face_references != 2) { report_error("counts"); goto done; }
	rc = 0;
done:
	if (pipes[0] >= 0) (void)close(pipes[0]);
	if (pipes[1] >= 0) (void)close(pipes[1]);
	if (api.handle) {
		if (!close_objects(&api, &library, &face)) rc = 1;
		if (!close_api(&api, 0)) rc = 1;
	}
	if (!rc) {
		printf("KWFEX_FT_GETPID_NS=");
		for (unsigned i = 0; i < GETPID_ROUNDS; ++i)
			printf("%s%" PRIu64, i ? "," : "", getpid_ns[i]);
		putchar('\n');
		printf("KWFEX_FT_SCOPES {\"libraries\":%u,\"reloads\":%u,\"childExit\":%d,"
		       "\"faceReferences\":%u,\"inheritedReference\":\"%s\","
		       "\"ink\":%" PRIu64 ",\"pixelHash\":\"%016" PRIx64 "\"}\n",
		       libraries, reloads, child_exit, face_references,
		       child.inherited_reference_visible ? "visible" : "rejected", baseline.ink, baseline.hash);
	}
	return rc;
}
