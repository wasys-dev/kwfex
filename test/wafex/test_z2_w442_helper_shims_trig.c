// SPDX-License-Identifier: MIT
// Verify helper_shims.c Cody-Waite / Payne-Hanek trig reduction accuracy across |x| >= 2^22.
#include <stdio.h>
#include <stdlib.h>
#include "../../backends/wafex/wasm/helper_shims.c"

typedef struct {
    double x;
    double ref_sin;
    double ref_cos;
    double ref_tan;
} trig_case_t;

static double dabs(double v) { return v < 0.0 ? -v : v; }

int main(void) {
    static const trig_case_t cases[] = {
        { 4194303.5, 7.49498435330174462e-01, 6.62006114350630726e-01, 1.13216240618164976e+00 },
        { 4194304.0, 9.75129394941707028e-01, 2.21636330777741253e-01, 4.39968208966414842e+00 },
        { 8388608.0, 4.32248202256797776e-01, -9.01754673758759284e-01, -4.79341238626542876e-01 },
        { 8769518.702, 9.99999968609288858e-01, 2.50562210389703127e-04, 3.99102469224698325e+03 },
        { 9999999.0, 9.90664647736126280e-01, -1.36321516004836163e-01, -7.26711877016524177e+00 },
        { -8769518.702, -9.99999968609288858e-01, 2.50562210389703127e-04, -3.99102469224698325e+03 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        double (*volatile fn_sin)(double) = sin;
        double (*volatile fn_cos)(double) = cos;
        double (*volatile fn_tan)(double) = tan;
        double s = fn_sin(cases[i].x);
        double c = fn_cos(cases[i].x);
        double t = fn_tan(cases[i].x);
        double es = dabs(s - cases[i].ref_sin);
        double ec = dabs(c - cases[i].ref_cos);
        double et = dabs(t - cases[i].ref_tan);
        if (!(es < 1e-13) || !(ec < 1e-13) || !(et < 1e-12)) {
            fprintf(stderr, "FAIL x=%.17g es=%.3e ec=%.3e et=%.3e\n", cases[i].x, es, ec, et);
            return 1;
        }
    }
    puts("Z2_W442_HELPER_SHIMS_TRIG_PASS");
    return 0;
}
