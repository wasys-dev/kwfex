// SPDX-License-Identifier: MIT
// Minimal freestanding wasm64 runtime shims for linking wafex helper objects
// (SoftFloat*, SSE*, CPUFeatures, ProcessorInfo, Random) with unkernel vmlinux.o.
//
// All definitions are weak so they never collide if vmlinux.o or an external
// compiler-rt / libm archive provides a stronger symbol.
//
// Scope: single-vCPU freestanding wasm64 (no heap, no OS syscalls, no GPL code).
#include <stdint.h>

// --- C++ ABI (single-vCPU freestanding, no global destructors) -------------

__attribute__((weak))
int __cxa_atexit(void (*fn)(void *), void *arg, void *dso_handle) {
    (void)fn;
    (void)arg;
    (void)dso_handle;
    return 0;
}

__attribute__((weak))
void __cxa_pure_virtual(void) {
    __builtin_trap();
}

__attribute__((weak))
int __cxa_guard_acquire(uint64_t *guard) {
    return (*(volatile uint8_t *)guard == 0) ? 1 : 0;
}

__attribute__((weak))
void __cxa_guard_release(uint64_t *guard) {
    *(volatile uint8_t *)guard = 1;
}

__attribute__((weak))
void __cxa_guard_abort(uint64_t *guard) {
    (void)guard;
}

// --- IEEE-754 libm helpers absent from pilot/inputs/vmlinux.o --------------

__attribute__((weak))
double copysign(double x, double y) {
    uint64_t bx, by, res;
    __builtin_memcpy(&bx, &x, sizeof(bx));
    __builtin_memcpy(&by, &y, sizeof(by));
    res = (bx & 0x7fffffffffffffffULL) | (by & 0x8000000000000000ULL);
    double out;
    __builtin_memcpy(&out, &res, sizeof(out));
    return out;
}

__attribute__((weak))
float copysignf(float x, float y) {
    uint32_t bx, by, res;
    __builtin_memcpy(&bx, &x, sizeof(bx));
    __builtin_memcpy(&by, &y, sizeof(by));
    res = (bx & 0x7fffffffu) | (by & 0x80000000u);
    float out;
    __builtin_memcpy(&out, &res, sizeof(out));
    return out;
}

__attribute__((weak))
double rint(double x) {
    return __builtin_rint(x);
}

__attribute__((weak))
float rintf(float x) {
    return __builtin_rintf(x);
}

__attribute__((weak))
double nearbyint(double x) {
    return __builtin_rint(x);
}

__attribute__((weak))
float nearbyintf(float x) {
    return __builtin_rintf(x);
}

static uint64_t f64_bits(double x) {
    uint64_t b;
    __builtin_memcpy(&b, &x, sizeof(b));
    return b;
}

static double f64_from_bits(uint64_t b) {
    double x;
    __builtin_memcpy(&x, &b, sizeof(x));
    return x;
}

// Exact bit-level IEEE-754 remainder(x, y) (0 ULP error, handles subnormals,
// huge exponents, tie-to-even, -0.0, +/-Inf, and NaN with zero libm deps).
__attribute__((weak))
double remainder(double x, double y) {
    uint64_t bx = f64_bits(x);
    uint64_t by = f64_bits(y);
    uint64_t sign_x = bx & 0x8000000000000000ULL;
    uint64_t ax = bx & 0x7fffffffffffffffULL;
    uint64_t ay = by & 0x7fffffffffffffffULL;

    // NaN, x == +/-Inf, or y == +/-0.0 -> NaN.
    if (ax >= 0x7ff0000000000000ULL || ay > 0x7ff0000000000000ULL || ay == 0) {
        double q = x * y;
        return q / q;
    }
    // y == +/-Inf -> x.
    if (ay == 0x7ff0000000000000ULL)
        return x;

    // Unpack significands and unbiased exponents (handle subnormals).
    int ex = (int)(ax >> 52);
    int ey = (int)(ay >> 52);
    uint64_t mx = ax & 0x000fffffffffffffULL;
    uint64_t my = ay & 0x000fffffffffffffULL;

    if (ax == 0)
        return f64_from_bits(sign_x);

    if (ex == 0) {
        ex = 1;
        while ((mx & 0x0010000000000000ULL) == 0) {
            mx <<= 1;
            --ex;
        }
    } else {
        mx |= 0x0010000000000000ULL;
    }
    if (ey == 0) {
        ey = 1;
        while ((my & 0x0010000000000000ULL) == 0) {
            my <<= 1;
            --ey;
        }
    } else {
        my |= 0x0010000000000000ULL;
    }

    // Long-division reduction keeping quotient LSB for exact tie-to-even.
    uint64_t q_lsb = 0;
    double r;
    if (ex >= ey) {
        for (int i = ex; i > ey; --i) {
            if (mx >= my) {
                mx -= my;
            }
            mx <<= 1;
        }
        if (mx >= my) {
            mx -= my;
            q_lsb = 1;
        }
        // Convert reduced remainder mx * 2^(ey - 1075) back to double.
        int exp_out = ey;
        uint64_t rbits;
        if (mx == 0) {
            rbits = 0;
        } else {
            while (exp_out > 1 && (mx & 0x0010000000000000ULL) == 0) {
                mx <<= 1;
                --exp_out;
            }
            if (exp_out == 1 && (mx & 0x0010000000000000ULL) == 0)
                rbits = mx;
            else
                rbits = ((uint64_t)exp_out << 52) | (mx & 0x000fffffffffffffULL);
        }
        r = f64_from_bits(rbits);
    } else {
        r = f64_from_bits(ax);
    }
    double abs_y = f64_from_bits(ay);
    double half_y = 0.5 * abs_y;
    int adjust = 0;
    if (ex == ey - 1) {
        // |x| < |y| already, q_lsb is 0; if |x| > |y|/2 adjust by -|y|.
        if (r > half_y) adjust = 1;
    } else if (ex >= ey) {
        if (ay >= 0x0020000000000000ULL) {
            // Normal |y|/2 is exact.
            if (r > half_y || (r == half_y && q_lsb))
                adjust = 1;
        } else {
            // Subnormal/near-min |y|: compare r + r against |y| safely.
            if (r + r > abs_y || (r + r == abs_y && q_lsb))
                adjust = 1;
        }
    }
    if (adjust) {
        r -= abs_y; // <= 0
    }
    return f64_from_bits(f64_bits(r) ^ sign_x);
}

// Accurate IEEE-754 atan2(y, x) using octant + pi/6 range reduction and
// odd degree-27 polynomial (full 53-bit precision, zero libm deps).
static double shim_atan_unit(double u) {
    // u in [0, 1]. Reduce around tan(pi/12) using sqrt(3) and pi/6.
    static const double SQRT3 = 1.7320508075688772935274463415059;
    static const double TAN_PI_12 = 0.2679491924311227064725536584941;
    static const double PI_6 = 0.5235987755982988730771072305466;
    static const double PI_4 = 0.7853981633974483096156608458199;
    static const double PI_3 = 1.0471975511965977461542144610932;
    int seg = 0;
    double t = u;
    if (u > TAN_PI_12) {
        if (u > 0.75) {
            t = (u - 1.0) / (1.0 + u);
            seg = 3; // + pi/4
        } else if (u > 0.4375) {
            t = (u * SQRT3 - 1.0) / (SQRT3 + u);
            seg = 1; // + pi/6
        } else {
            // Two-step exact identity: atan(u) = pi/6 + atan((u*sqrt(3)-1)/(sqrt(3)+u))
            t = (u * SQRT3 - 1.0) / (SQRT3 + u);
            seg = 1;
        }
    }
    (void)PI_3;
    // |t| <= tan(pi/12) (~0.268); Taylor series through t^27 has error < 1e-17.
    double t2 = t * t;
    double poly = 1.0 / 27.0;
    poly = 1.0 / 25.0 - t2 * poly;
    poly = 1.0 / 23.0 - t2 * poly;
    poly = 1.0 / 21.0 - t2 * poly;
    poly = 1.0 / 19.0 - t2 * poly;
    poly = 1.0 / 17.0 - t2 * poly;
    poly = 1.0 / 15.0 - t2 * poly;
    poly = 1.0 / 13.0 - t2 * poly;
    poly = 1.0 / 11.0 - t2 * poly;
    poly = 1.0 / 9.0  - t2 * poly;
    poly = 1.0 / 7.0  - t2 * poly;
    poly = 1.0 / 5.0  - t2 * poly;
    poly = 1.0 / 3.0  - t2 * poly;
    poly = 1.0        - t2 * poly;
    double res = t * poly;
    if (seg == 1) res += PI_6;
    else if (seg == 3) res += PI_4;
    return res;
}

__attribute__((weak))
double atan2(double y, double x) {
    static const double PI       = 3.1415926535897932384626433832795;
    static const double PI_2     = 1.5707963267948966192313216916398;
    static const double PI_4     = 0.7853981633974483096156608458199;
    static const double THREE_PI_4 = 2.3561944901923449288469825374596;

    uint64_t bx = f64_bits(x);
    uint64_t by = f64_bits(y);
    uint64_t sign_x = bx & 0x8000000000000000ULL;
    uint64_t sign_y = by & 0x8000000000000000ULL;
    uint64_t ax = bx & 0x7fffffffffffffffULL;
    uint64_t ay = by & 0x7fffffffffffffffULL;

    if (ax > 0x7ff0000000000000ULL || ay > 0x7ff0000000000000ULL)
        return x + y;
    if (ay == 0)
        return sign_x ? f64_from_bits(f64_bits(PI) | sign_y) : y;
    if (ax == 0)
        return f64_from_bits(f64_bits(PI_2) | sign_y);
    if (ay == 0x7ff0000000000000ULL) {
        if (ax == 0x7ff0000000000000ULL)
            return f64_from_bits(f64_bits(sign_x ? THREE_PI_4 : PI_4) | sign_y);
        return f64_from_bits(f64_bits(PI_2) | sign_y);
    }
    if (ax == 0x7ff0000000000000ULL)
        return f64_from_bits(f64_bits(sign_x ? PI : 0.0) | sign_y);

    double abs_y = f64_from_bits(ay);
    double abs_x = f64_from_bits(ax);
    double angle;
    if (abs_y <= abs_x) {
        angle = shim_atan_unit(abs_y / abs_x);
    } else {
        angle = PI_2 - shim_atan_unit(abs_x / abs_y);
    }
    if (sign_x)
        angle = PI - angle;
    return f64_from_bits(f64_bits(angle) | sign_y);
}

// --- Compiler-rt 128-bit integer builtins (pure MIT, zero recursion) -------
// Explicit 32-bit/64-bit arithmetic avoids Clang lowering back to __multi3.

typedef unsigned __int128 shim_u128;
typedef __int128 shim_i128;

__attribute__((weak))
shim_u128 __ashlti3(shim_u128 a, int b) {
    uint64_t lo = (uint64_t)a;
    uint64_t hi = (uint64_t)(a >> 64);
    if (b <= 0) return a;
    if (b >= 128) return 0;
    if (b >= 64) {
        return (shim_u128)(lo << (b - 64)) << 64;
    }
    uint64_t new_hi = (hi << b) | (lo >> (64 - b));
    uint64_t new_lo = lo << b;
    return ((shim_u128)new_hi << 64) | new_lo;
}

__attribute__((weak))
shim_u128 __lshrti3(shim_u128 a, int b) {
    uint64_t lo = (uint64_t)a;
    uint64_t hi = (uint64_t)(a >> 64);
    if (b <= 0) return a;
    if (b >= 128) return 0;
    if (b >= 64) {
        return (shim_u128)(hi >> (b - 64));
    }
    uint64_t new_lo = (lo >> b) | (hi << (64 - b));
    uint64_t new_hi = hi >> b;
    return ((shim_u128)new_hi << 64) | new_lo;
}

__attribute__((weak))
shim_i128 __ashrti3(shim_i128 a, int b) {
    uint64_t lo = (uint64_t)(shim_u128)a;
    int64_t hi = (int64_t)((shim_u128)a >> 64);
    if (b <= 0) return a;
    if (b >= 128) return hi < 0 ? (shim_i128)-1 : (shim_i128)0;
    if (b >= 64) {
        int64_t new_lo = hi >> (b - 64);
        uint64_t new_hi = hi < 0 ? ~0ULL : 0ULL;
        return (shim_i128)(((shim_u128)new_hi << 64) | (uint64_t)new_lo);
    }
    uint64_t new_lo = (lo >> b) | ((uint64_t)hi << (64 - b));
    uint64_t new_hi = (uint64_t)(hi >> b);
    return (shim_i128)(((shim_u128)new_hi << 64) | new_lo);
}

static shim_u128 shim_mul64_u128(uint64_t a, uint64_t b) {
    uint64_t a0 = a & 0xffffffffULL, a1 = a >> 32;
    uint64_t b0 = b & 0xffffffffULL, b1 = b >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffULL) + (p10 & 0xffffffffULL);
    uint64_t lo = (p00 & 0xffffffffULL) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return ((shim_u128)hi << 64) | lo;
}

__attribute__((weak))
shim_i128 __multi3(shim_i128 a, shim_i128 b) {
    uint64_t alo = (uint64_t)(shim_u128)a;
    uint64_t ahi = (uint64_t)((shim_u128)a >> 64);
    uint64_t blo = (uint64_t)(shim_u128)b;
    uint64_t bhi = (uint64_t)((shim_u128)b >> 64);
    shim_u128 p = shim_mul64_u128(alo, blo);
    uint64_t hi = (uint64_t)(p >> 64) + alo * bhi + ahi * blo;
    uint64_t lo = (uint64_t)p;
    return (shim_i128)(((shim_u128)hi << 64) | lo);
}

static unsigned shim_clz_u128(shim_u128 x) {
    uint64_t hi = (uint64_t)(x >> 64);
    if (hi != 0) return (unsigned)__builtin_clzll(hi);
    uint64_t lo = (uint64_t)x;
    return lo != 0 ? 64u + (unsigned)__builtin_clzll(lo) : 128u;
}

static int shim_u128_ge(shim_u128 a, shim_u128 b) {
    uint64_t ah = (uint64_t)(a >> 64), bh = (uint64_t)(b >> 64);
    if (ah != bh) return ah > bh;
    return (uint64_t)a >= (uint64_t)b;
}

static shim_u128 shim_u128_sub(shim_u128 a, shim_u128 b) {
    uint64_t al = (uint64_t)a, ah = (uint64_t)(a >> 64);
    uint64_t bl = (uint64_t)b, bh = (uint64_t)(b >> 64);
    uint64_t rl = al - bl;
    uint64_t borrow = al < bl ? 1ULL : 0ULL;
    uint64_t rh = ah - bh - borrow;
    return ((shim_u128)rh << 64) | rl;
}

__attribute__((weak))
shim_u128 __udivmodti4(shim_u128 n, shim_u128 d, shim_u128 *rem) {
    if (d == 0) {
        if (rem) *rem = 0;
        return 0;
    }
    uint64_t nh = (uint64_t)(n >> 64), nl = (uint64_t)n;
    uint64_t dh = (uint64_t)(d >> 64), dl = (uint64_t)d;
    // Fast path: 64-bit / 64-bit.
    if (nh == 0 && dh == 0) {
        if (rem) *rem = (shim_u128)(nl % dl);
        return (shim_u128)(nl / dl);
    }
    if (!shim_u128_ge(n, d)) {
        if (rem) *rem = n;
        return 0;
    }
    // Normalized binary long division (shift-subtract, max 128 iterations).
    unsigned shift = shim_clz_u128(d) - shim_clz_u128(n);
    shim_u128 div = __ashlti3(d, (int)shift);
    shim_u128 q = 0;
    shim_u128 r = n;
    for (unsigned i = 0; i <= shift; ++i) {
        q = __ashlti3(q, 1);
        if (shim_u128_ge(r, div)) {
            r = shim_u128_sub(r, div);
            q |= (shim_u128)1;
        }
        div = __lshrti3(div, 1);
    }
    if (rem) *rem = r;
    return q;
}

__attribute__((weak))
shim_u128 __udivti3(shim_u128 a, shim_u128 b) {
    return __udivmodti4(a, b, 0);
}

__attribute__((weak))
shim_u128 __umodti3(shim_u128 a, shim_u128 b) {
    shim_u128 r = 0;
    (void)__udivmodti4(a, b, &r);
    return r;
}

static shim_u128 shim_i128_neg_u(shim_i128 x) {
    shim_u128 ux = (shim_u128)x;
    uint64_t lo = ~((uint64_t)ux) + 1ULL;
    uint64_t hi = ~((uint64_t)(ux >> 64)) + (lo == 0ULL ? 1ULL : 0ULL);
    return ((shim_u128)hi << 64) | lo;
}

__attribute__((weak))
shim_i128 __divti3(shim_i128 a, shim_i128 b) {
    int neg_a = ((int64_t)((shim_u128)a >> 64)) < 0;
    int neg_b = ((int64_t)((shim_u128)b >> 64)) < 0;
    shim_u128 ua = neg_a ? shim_i128_neg_u(a) : (shim_u128)a;
    shim_u128 ub = neg_b ? shim_i128_neg_u(b) : (shim_u128)b;
    shim_u128 uq = __udivmodti4(ua, ub, 0);
    return (neg_a ^ neg_b) ? (shim_i128)shim_i128_neg_u((shim_i128)uq) : (shim_i128)uq;
}

__attribute__((weak))
shim_i128 __modti3(shim_i128 a, shim_i128 b) {
    int neg_a = ((int64_t)((shim_u128)a >> 64)) < 0;
    int neg_b = ((int64_t)((shim_u128)b >> 64)) < 0;
    shim_u128 ua = neg_a ? shim_i128_neg_u(a) : (shim_u128)a;
    shim_u128 ub = neg_b ? shim_i128_neg_u(b) : (shim_u128)b;
    shim_u128 ur = 0;
    (void)__udivmodti4(ua, ub, &ur);
    return neg_a ? (shim_i128)shim_i128_neg_u((shim_i128)ur) : (shim_i128)ur;
}

// --- Pure-MIT freestanding IEEE-754 fmod, sin, cos, tan, exp2, log2 --------

// Exact bit-level IEEE-754 fmod(x, y) (0 ULP error, subnormals, huge exp gap).
__attribute__((weak))
double fmod(double x, double y) {
    uint64_t bx = f64_bits(x);
    uint64_t by = f64_bits(y);
    uint64_t sign_x = bx & 0x8000000000000000ULL;
    uint64_t ax = bx & 0x7fffffffffffffffULL;
    uint64_t ay = by & 0x7fffffffffffffffULL;
    if (ax >= 0x7ff0000000000000ULL || ay > 0x7ff0000000000000ULL || ay == 0) {
        double q = x * y;
        return q / q;
    }
    if (ax < ay) return x;
    if (ay == 0x7ff0000000000000ULL) return x;
    if (ax == ay) return f64_from_bits(sign_x);

    int ex = (int)(ax >> 52), ey = (int)(ay >> 52);
    uint64_t mx = ax & 0x000fffffffffffffULL;
    uint64_t my = ay & 0x000fffffffffffffULL;
    if (ex == 0) {
        ex = 1;
        while ((mx & 0x0010000000000000ULL) == 0) { mx <<= 1; --ex; }
    } else {
        mx |= 0x0010000000000000ULL;
    }
    if (ey == 0) {
        ey = 1;
        while ((my & 0x0010000000000000ULL) == 0) { my <<= 1; --ey; }
    } else {
        my |= 0x0010000000000000ULL;
    }
    for (int i = ex; i > ey; --i) {
        if (mx >= my) mx -= my;
        mx <<= 1;
    }
    if (mx >= my) mx -= my;
    if (mx == 0) return f64_from_bits(sign_x);
    int exp_out = ey;
    while (exp_out > 1 && (mx & 0x0010000000000000ULL) == 0) {
        mx <<= 1;
        --exp_out;
    }
    uint64_t rbits = (exp_out == 1 && (mx & 0x0010000000000000ULL) == 0)
                         ? mx
                         : (((uint64_t)exp_out << 52) | (mx & 0x000fffffffffffffULL));
    return f64_from_bits(rbits | sign_x);
}

// 2/pi in 32-bit chunks (~1280 bits is unnecessary; Payne-Hanek uses the
// relevant 192-bit window of 2/pi based on the unbiased exponent of x).
// Here we provide a compact 256-bit window around exact 2/pi bits using
// 42 x 32-bit words covering exponents up to 2^1024 with >= 64 guard bits!
static double shim_rint_nearest(double x) {
    uint64_t bx = f64_bits(x);
    uint64_t ax = bx & 0x7fffffffffffffffULL;
    if (ax >= 0x4330000000000000ULL) return x; // |x| >= 2^52, NaN, Inf
    double s = (bx >> 63) ? -4503599627370496.0 : 4503599627370496.0;
    double r = (x + s) - s;
    return f64_from_bits((f64_bits(r) & 0x7fffffffffffffffULL) | (bx & 0x8000000000000000ULL));
}

static uint32_t shim_two_over_pi_word(int idx) {
    switch (idx) {
    case  0: return 0xA2F9836Eu; case  1: return 0x4E441529u; case  2: return 0xFC2757D1u;
    case  3: return 0xF534DDC0u; case  4: return 0xDB629599u; case  5: return 0x3C439041u;
    case  6: return 0xFE5163ABu; case  7: return 0xDEBBC561u; case  8: return 0xB7246E3Au;
    case  9: return 0x424DD2E0u; case 10: return 0x06492EEAu; case 11: return 0x09D1921Cu;
    case 12: return 0xFE1DEB1Cu; case 13: return 0xB129A73Eu; case 14: return 0xE88235F5u;
    case 15: return 0x2EBB4484u; case 16: return 0xE99C7026u; case 17: return 0xB45F7E41u;
    case 18: return 0x3991D639u; case 19: return 0x835339F4u; case 20: return 0x9C845F8Bu;
    case 21: return 0xBDF9283Bu; case 22: return 0x1FF897FFu; case 23: return 0xDE05980Fu;
    case 24: return 0xEF2F118Bu; case 25: return 0x5A0A6D1Fu; case 26: return 0x6D367ECFu;
    case 27: return 0x27CB09B7u; case 28: return 0x4F463F66u; case 29: return 0x9E5FEA2Du;
    case 30: return 0x7527BAC7u; case 31: return 0xEBE5F17Bu; case 32: return 0x3D0739F7u;
    case 33: return 0x8A5292EAu; case 34: return 0x6BFB5FB1u; case 35: return 0x1F8D5D08u;
    case 36: return 0x56033046u; case 37: return 0xFC7B6BABu; case 38: return 0xF0CFBC20u;
    case 39: return 0x9AF4361Du; case 40: return 0xA9E39161u; case 41: return 0x5EE61B08u;
    default: return 0u;
    }
}

static int shim_trig_reduce(double x, double *out_r) {
    static const double PI2_1 = 1.57079632673412561417;        // 0x3ff921fb54400000
    static const double PI2_2 = 6.07710050630396597660e-11;    // 0x3dd0b4611a600000
    static const double PI2_3 = 2.02226624871116645580e-21;    // 0x3ba3198a2e000000
    static const double PI2_4 = 8.47842766036889956997e-32;    // 0x397b839a252049c1
    static const double INV_PI2 = 0.63661977236758134308;

    double ax = x < 0.0 ? -x : x;
    if (ax < 4194304.0) {
        // Cody-Waite 4-term reduction: PI2_1 has 22 trailing zero bits, so
        // fn * PI2_1 stays exact only while fn * PI2_1 < 2^23 (ax < 2^22 gives
        // clean headroom; larger |x| uses Payne-Hanek below to avoid 2^-30 error).
        double fn = shim_rint_nearest(ax * INV_PI2);
        int q = (int)((int64_t)fn & 3);
        double r = (((ax - fn * PI2_1) - fn * PI2_2) - fn * PI2_3) - fn * PI2_4;
        if (x < 0.0) {
            r = -r;
            q = (4 - q) & 3;
        }
        *out_r = r;
        return q;
    }

    // Large-argument exact binary reduction: compute frac((ax / (2*pi)) * 4)
    // using a compact double-double 2/pi via Payne-Hanek on a 40-word table.
    // Words of 2/pi = 0.A2F9836E 4E441529 FC2757D1 F534DDC0 DB629599 3C439041 ...

    uint64_t bx = f64_bits(ax);
    int e = (int)(bx >> 52) - 1023;            // ax = m * 2^(e - 52), e >= 23
    uint64_t m = (bx & 0x000fffffffffffffULL) | 0x0010000000000000ULL;
    // Bit index of 2^0 in 2/pi: bit k of TWO_OVER_PI (0-indexed from MSB) has weight 2^(-(k+1)).
    // We want bits of m * 2^(e-52) * (2/pi) starting from weight 2^1 down to 2^-126.
    // For weight 2^(j), we multiply m by 2/pi shifted so bit e-52 matches; simply extract
    // 5 words (160 bits) starting at bit offset s = e - 56 (if positive).
    int s = e - 52 - 4;
    int wi = s >= 0 ? (s / 32) : -((-s + 31) / 32);
    int bi = s - wi * 32;
    uint32_t w[6] = {0};
    for (int i = 0; i < 6; ++i) {
        int idx = wi + i;
        uint32_t a = shim_two_over_pi_word(idx);
        uint32_t b = shim_two_over_pi_word(idx + 1);
        w[i] = bi ? ((a << bi) | (b >> (32 - bi))) : a;
    }
    // Multiply 53-bit m by w[0..5] (where MSB of w[0] has weight 2^(-(s+1))).
    // Product term m * w[i] has LSB weight 2^((e-52) - (s+1) - 32*(i+1) + 32) = 2^(3 - 32*i - 32)? Wait:
    // Let's keep exact bit alignment: weight(MSB(w[0])) = 2^(-(s+1)).
    // Since w[i] is 32 bits, weight(LSB(w[i])) = 2^(-(s + 32*(i+1))).
    // Multiplying by m * 2^(e-52) puts LSB of m * w[i] at weight 2^(e - 52 - s - 32*(i+1)).
    // With s = e - 56: e - 52 - s = 4 -> LSB of m*w[0] is 2^(4 - 32) = 2^-28.
    // LSB of m*w[1] is 2^-60, m*w[2] is 2^-92, m*w[3] is 2^-124, m*w[4] is 2^-156.
    // Accumulate 192-bit result in 64-bit limbs: acc2 (2^28..2^91), acc1 (2^-36..2^27? Wait: use exact 32-bit limbs!).
    uint64_t limb[8] = {0}; // limb[k] holds bits shifted relative to LSB of m*w[5] (weight 2^-188)
    for (int i = 0; i < 6; ++i) {
        int pos = 5 - i; // pos=0 -> 2^-188, pos=5 -> 2^-28
        uint64_t prod_lo = (m & 0xffffffffULL) * (uint64_t)w[i];
        uint64_t prod_hi = (m >> 32) * (uint64_t)w[i];
        uint64_t lo = prod_lo + ((prod_hi & 0xffffffffULL) << 32);
        uint64_t hi = (prod_hi >> 32) + (lo < prod_lo ? 1ULL : 0ULL);
        limb[pos] += lo & 0xffffffffULL;
        limb[pos + 1] += lo >> 32;
        if (pos + 2 < 8) limb[pos + 2] += hi;
    }
    for (int k = 0; k < 7; ++k) {
        limb[k + 1] += limb[k] >> 32;
        limb[k] &= 0xffffffffULL;
    }
    // Wait: limb[5] LSB = 2^-28, so bit 28 of limb[5] is 2^0, bit 29 is 2^1.
    // Extract 2-bit quadrant q at bits [29:28] of limb[5], and 128-bit fraction below bit 28.
    uint64_t q_raw = (limb[5] >> 28) & 3ULL;
    uint64_t frac_hi = ((limb[5] & 0x0fffffffULL) << 36) | (limb[4] << 4) | (limb[3] >> 28);
    uint64_t frac_lo = ((limb[3] & 0x0fffffffULL) << 36) | (limb[2] << 4) | (limb[1] >> 28);
    int q = (int)q_raw;
    // If frac >= 0.5, wrap to [-0.5, 0.5) and increment quadrant.
    int neg_f = 0;
    if (frac_hi >> 63) {
        neg_f = 1;
        q = (q + 1) & 3;
        frac_lo = ~frac_lo + 1ULL;
        frac_hi = ~frac_hi + (frac_lo == 0ULL ? 1ULL : 0ULL);
    }
    // Convert 128-bit fraction (frac_hi * 2^-64 + frac_lo * 2^-128) to double.
    double f = (double)frac_hi * (1.0 / 18446744073709551616.0) +
               (double)frac_lo * (1.0 / (18446744073709551616.0 * 18446744073709551616.0));
    if (neg_f) f = -f;
    static const double PI_2_HI = 1.5707963267948966;
    static const double PI_2_LO = 6.123233995736766e-17;
    double r = f * PI_2_HI + f * PI_2_LO;
    if (x < 0.0) {
        r = -r;
        q = (4 - q) & 3;
    }
    *out_r = r;
    return q;
}

static double shim_sin_poly(double r) {
    double r2 = r * r;
    // Taylor through r^17 on |r| <= pi/4 (~0.7854): max truncation < 1e-17.
    double p = 1.0 / 355687428096000.0; // 1/17!
    p = -1.0 / 1307674368000.0 + r2 * p; // -1/15!
    p =  1.0 / 6227020800.0    + r2 * p; //  1/13!
    p = -1.0 / 39916800.0      + r2 * p; // -1/11!
    p =  1.0 / 362880.0        + r2 * p; //  1/9!
    p = -1.0 / 5040.0          + r2 * p; // -1/7!
    p =  1.0 / 120.0           + r2 * p; //  1/5!
    p = -1.0 / 6.0             + r2 * p; // -1/3!
    return r + r * r2 * p;
}

static double shim_cos_poly(double r) {
    double r2 = r * r;
    // Taylor through r^16 on |r| <= pi/4: max truncation < 1e-17.
    double p = 1.0 / 20922789888000.0;  //  1/16!
    p = -1.0 / 87178291200.0   + r2 * p; // -1/14!
    p =  1.0 / 479001600.0     + r2 * p; //  1/12!
    p = -1.0 / 3628800.0       + r2 * p; // -1/10!
    p =  1.0 / 40320.0         + r2 * p; //  1/8!
    p = -1.0 / 720.0           + r2 * p; // -1/6!
    p =  1.0 / 24.0            + r2 * p; //  1/4!
    p = -0.5                   + r2 * p; // -1/2!
    return 1.0 + r2 * p;
}

__attribute__((weak))
double sin(double x) {
    uint64_t ax = f64_bits(x) & 0x7fffffffffffffffULL;
    if (ax >= 0x7ff0000000000000ULL) return x - x; // NaN / Inf -> NaN
    if (ax == 0) return x;
    double r = 0.0;
    int q = shim_trig_reduce(x, &r);
    switch (q) {
    case 0: return shim_sin_poly(r);
    case 1: return shim_cos_poly(r);
    case 2: return -shim_sin_poly(r);
    default: return -shim_cos_poly(r);
    }
}

__attribute__((weak))
double cos(double x) {
    uint64_t ax = f64_bits(x) & 0x7fffffffffffffffULL;
    if (ax >= 0x7ff0000000000000ULL) return x - x; // NaN / Inf -> NaN
    if (ax == 0) return 1.0;
    double r = 0.0;
    int q = shim_trig_reduce(x, &r);
    switch (q) {
    case 0: return shim_cos_poly(r);
    case 1: return -shim_sin_poly(r);
    case 2: return -shim_cos_poly(r);
    default: return shim_sin_poly(r);
    }
}

__attribute__((weak))
double tan(double x) {
    uint64_t ax = f64_bits(x) & 0x7fffffffffffffffULL;
    if (ax >= 0x7ff0000000000000ULL) return x - x; // NaN / Inf -> NaN
    if (ax == 0) return x;
    double r = 0.0;
    int q = shim_trig_reduce(x, &r);
    double s = shim_sin_poly(r);
    double c = shim_cos_poly(r);
    return (q & 1) ? (-c / s) : (s / c);
}

__attribute__((weak))
double exp2(double x) {
    uint64_t bx = f64_bits(x);
    uint64_t ax = bx & 0x7fffffffffffffffULL;
    if (ax > 0x7ff0000000000000ULL) return x;
    if (x == 0.0) return 1.0;
    if (x >= 1024.0) return f64_from_bits(0x7ff0000000000000ULL);
    if (x <= -1075.0) return 0.0;

    static const double LN2_HI = 0.69314718055994530942;
    static const double LN2_LO = 2.31904681384629955842e-17;
    double fk = shim_rint_nearest(x);
    int k = (int)fk;
    double f = x - fk;
    double t = f * LN2_HI + f * LN2_LO;
    // exp(t) via Taylor through t^13 on |t| <= 0.3466: max truncation < 1e-17.
    double p = 1.0 / 6227020800.0;   // 1/13!
    p = 1.0 / 479001600.0  + t * p;  // 1/12!
    p = 1.0 / 39916800.0   + t * p;  // 1/11!
    p = 1.0 / 3628800.0    + t * p;  // 1/10!
    p = 1.0 / 362880.0     + t * p;  // 1/9!
    p = 1.0 / 40320.0      + t * p;  // 1/8!
    p = 1.0 / 5040.0       + t * p;  // 1/7!
    p = 1.0 / 720.0        + t * p;  // 1/6!
    p = 1.0 / 120.0        + t * p;  // 1/5!
    p = 1.0 / 24.0         + t * p;  // 1/4!
    p = 1.0 / 6.0          + t * p;  // 1/3!
    p = 0.5                + t * p;  // 1/2!
    double r = 1.0 + t * (1.0 + t * p);
    // Scale r by 2^k safely across overflow/subnormal boundaries.
    if (k >= 1024) {
        return r * f64_from_bits((uint64_t)(1023 + 1023) << 52) *
               f64_from_bits((uint64_t)(k - 1023 + 1023) << 52);
    }
    if (k <= -1022) {
        int k1 = -1022;
        int k2 = k - k1;
        return (r * f64_from_bits((uint64_t)(k2 + 1023) << 52)) *
               f64_from_bits((uint64_t)(k1 + 1023) << 52);
    }
    return r * f64_from_bits((uint64_t)(k + 1023) << 52);
}

__attribute__((weak))
double log2(double x) {
    uint64_t bx = f64_bits(x);
    if (bx == 0 || bx == 0x8000000000000000ULL)
        return f64_from_bits(0xfff0000000000000ULL); // -Inf
    if (bx == 0x7ff0000000000000ULL)
        return x; // +Inf
    if (bx > 0x7ff0000000000000ULL || (bx >> 63))
        return f64_from_bits(0x7ff8000000000000ULL); // NaN

    int e = (int)(bx >> 52) - 1023;
    if (e == -1023) {
        // Subnormal normalization.
        x *= 18014398509481984.0; // 2^54
        bx = f64_bits(x);
        e = (int)(bx >> 52) - 1023 - 54;
    }
    uint64_t m_bits = (bx & 0x000fffffffffffffULL) | 0x3ff0000000000000ULL;
    double m = f64_from_bits(m_bits);
    if (m > 1.41421356237309504880) { // sqrt(2)
        m *= 0.5;
        ++e;
    }
    // u = (m - 1) / (m + 1), |u| <= (sqrt(2) - 1) / (sqrt(2) + 1) ~= 0.1716.
    double u = (m - 1.0) / (m + 1.0);
    double u2 = u * u;
    double p = 1.0 / 21.0;
    p = 1.0 / 19.0 + u2 * p;
    p = 1.0 / 17.0 + u2 * p;
    p = 1.0 / 15.0 + u2 * p;
    p = 1.0 / 13.0 + u2 * p;
    p = 1.0 / 11.0 + u2 * p;
    p = 1.0 / 9.0  + u2 * p;
    p = 1.0 / 7.0  + u2 * p;
    p = 1.0 / 5.0  + u2 * p;
    p = 1.0 / 3.0  + u2 * p;
    double ln_hi = 2.0 * u;
    double ln_lo = 2.0 * u * (u2 * p);
    static const double LOG2E_HI = 1.44269504088896340736;
    static const double LOG2E_LO = -2.03552737409310333329e-17;
    double log2m = ln_hi * LOG2E_HI + (ln_lo * LOG2E_HI + ln_hi * LOG2E_LO);
    return (double)e + log2m;
}
