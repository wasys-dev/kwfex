/* SPDX-License-Identifier: MIT */
/* Capture HarfBuzz's real hb-ft outline callbacks. The includer supplies mix(). */
#include <math.h>
#include <stdint.h>
#include <string.h>

struct hb_outline_capture {
	uint64_t hash;
	unsigned events, moves, lines, quadratics, cubics, closes, segments;
	int open, failed;
};

static void hb_outline_event(struct hb_outline_capture *c, uint32_t op, const float *xy, unsigned n)
{
	_Static_assert(sizeof(float) == sizeof(uint32_t), "32-bit float required");
	if (c->failed || c->events >= 65536) {
		c->failed = 1;
		return;
	}
	++c->events;
	c->hash = mix(c->hash, op);
	for (unsigned i = 0; i < n; ++i) {
		uint32_t bits;
		if (!isfinite(xy[i])) {
			c->failed = 1;
			return;
		}
		memcpy(&bits, &xy[i], sizeof(bits));
		c->hash = mix(c->hash, bits);
	}
}

static void hb_outline_move(hb_draw_funcs_t *funcs, void *data, hb_draw_state_t *state,
			    float x, float y, void *user)
{
	struct hb_outline_capture *c = data;
	const float xy[] = {x, y};
	(void)funcs; (void)state; (void)user;
	if (c->failed) return;
	if (c->open) { c->failed = 1; return; }
	hb_outline_event(c, 'M', xy, 2);
	++c->moves;
	c->open = 1;
	c->segments = 0;
}

static void hb_outline_line(hb_draw_funcs_t *funcs, void *data, hb_draw_state_t *state,
			    float x, float y, void *user)
{
	struct hb_outline_capture *c = data;
	const float xy[] = {x, y};
	(void)funcs; (void)state; (void)user;
	if (c->failed) return;
	if (!c->open) { c->failed = 1; return; }
	hb_outline_event(c, 'L', xy, 2);
	++c->lines;
	++c->segments;
}

static void hb_outline_quadratic(hb_draw_funcs_t *funcs, void *data, hb_draw_state_t *state,
				 float cx, float cy, float x, float y, void *user)
{
	struct hb_outline_capture *c = data;
	const float xy[] = {cx, cy, x, y};
	(void)funcs; (void)state; (void)user;
	if (c->failed) return;
	if (!c->open) { c->failed = 1; return; }
	hb_outline_event(c, 'Q', xy, 4);
	++c->quadratics;
	++c->segments;
}

static void hb_outline_cubic(hb_draw_funcs_t *funcs, void *data, hb_draw_state_t *state,
			     float c1x, float c1y, float c2x, float c2y, float x, float y, void *user)
{
	struct hb_outline_capture *c = data;
	const float xy[] = {c1x, c1y, c2x, c2y, x, y};
	(void)funcs; (void)state; (void)user;
	if (c->failed) return;
	if (!c->open) { c->failed = 1; return; }
	hb_outline_event(c, 'C', xy, 6);
	++c->cubics;
	++c->segments;
}

static void hb_outline_close(hb_draw_funcs_t *funcs, void *data, hb_draw_state_t *state, void *user)
{
	struct hb_outline_capture *c = data;
	(void)funcs; (void)state; (void)user;
	if (c->failed) return;
	if (!c->open || !c->segments) { c->failed = 1; return; }
	hb_outline_event(c, 'Z', NULL, 0);
	++c->closes;
	c->open = 0;
}

static int measure_outline_paths(hb_font_t *font, uint64_t *hash, unsigned *moves,
				 unsigned *lines, unsigned *quadratics, unsigned *closes)
{
	hb_draw_funcs_t *funcs = NULL;
	hb_codepoint_t glyphs[2] = {0};
	struct hb_outline_capture first = {0};
	int ok = 0;
	if (!font || !hash || !moves || !lines || !quadratics || !closes ||
	    !hb_ft_font_get_ft_face(font) ||
	    !hb_font_get_nominal_glyph(font, 'A', &glyphs[0]) ||
	    !hb_font_get_nominal_glyph(font, 'g', &glyphs[1]) ||
	    !glyphs[0] || !glyphs[1] || glyphs[0] == glyphs[1]) return 0;
	funcs = hb_draw_funcs_create();
	if (funcs == hb_draw_funcs_get_empty()) goto done;
	hb_draw_funcs_set_move_to_func(funcs, hb_outline_move, NULL, NULL);
	hb_draw_funcs_set_line_to_func(funcs, hb_outline_line, NULL, NULL);
	hb_draw_funcs_set_quadratic_to_func(funcs, hb_outline_quadratic, NULL, NULL);
	hb_draw_funcs_set_cubic_to_func(funcs, hb_outline_cubic, NULL, NULL);
	hb_draw_funcs_set_close_path_func(funcs, hb_outline_close, NULL, NULL);
	hb_draw_funcs_make_immutable(funcs);
	for (unsigned pass = 0; pass < 2; ++pass) {
		struct hb_outline_capture c = {0};
		c.hash = UINT64_C(14695981039346656037);
		for (unsigned g = 0; g < 2; ++g) {
			unsigned before = c.moves;
			/* Delimit glyphs as well as commands in the hash. */
			c.hash = mix(mix(c.hash, 'G'), glyphs[g]);
			if (!hb_font_draw_glyph_or_fail(font, glyphs[g], funcs, &c) ||
			    c.failed || c.open || c.moves == before) goto done;
			c.hash = mix(c.hash, 'E');
		}
		if (!c.moves || !c.lines || !c.quadratics || c.moves != c.closes) goto done;
		if (!pass) first = c;
		else if (c.hash != first.hash || c.events != first.events ||
			 c.moves != first.moves || c.lines != first.lines ||
			 c.quadratics != first.quadratics || c.cubics != first.cubics ||
			 c.closes != first.closes) goto done;
	}
	*hash = first.hash;
	*moves = first.moves;
	*lines = first.lines;
	*quadratics = first.quadratics;
	*closes = first.closes;
	ok = 1;
done:
	if (funcs) hb_draw_funcs_destroy(funcs);
	return ok;
}
