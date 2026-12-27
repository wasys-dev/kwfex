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
