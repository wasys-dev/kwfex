// SPDX-License-Identifier: MIT
// Untimed reference for gzip + zlib on one auto-detect stream. Decode twice
// including a bad trailer, then reset and verify recovery on the same handle.
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <zlib.h>
static _Alignas(4096) unsigned char input[4096];
static unsigned char output[4096];
static const char payload[]="first gzip, then a zlib member";
static void check(int bits) {
    z_stream dec={0};
    assert(inflateInit2(&dec,bits)==Z_OK);
    for (int i=0;i<3;i++) {
        if (i) assert(inflateReset(&dec)==Z_OK);
        assert(dec.total_in==0 && dec.total_out==0);
        z_stream enc={0};
        assert(deflateInit2(&enc,6,Z_DEFLATED,i==2?15:31,8,Z_DEFAULT_STRATEGY)==Z_OK);
        enc.next_in=(Bytef *)payload;
        enc.avail_in=sizeof(payload);
        enc.next_out=input;
        enc.avail_out=sizeof(input);
        assert(deflate(&enc,Z_FINISH)==Z_STREAM_END);
        unsigned len=enc.total_out;
        assert(deflateEnd(&enc)==Z_OK);
        if (i==1) input[len-1]^=1;
        dec.next_in=input;
        dec.avail_in=len;
        memset(output,0xa5,sizeof(output));
        dec.next_out=output;
        dec.avail_out=sizeof(output);
        assert(inflate(&dec,Z_FINISH)==(i==1?Z_DATA_ERROR:Z_STREAM_END));
        assert(dec.total_out==sizeof(payload) && !memcmp(output,payload,sizeof(payload)));
        assert(output[sizeof(payload)]==0xa5);
    }
    assert(inflateEnd(&dec)==Z_OK);
}
int main(void) {
    check(32);
    check(47);
    puts("MEMBERS_OK");
    return 0;
}
