/* SPDX-License-Identifier: MIT */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum { RATE = 48000, CHANNELS = 2, RESET_FRAMES = 24000, REUSE_FRAMES = 4800 };

static int16_t tagged_sample(int tag, uint32_t frame) {
    int32_t step = (int32_t)((frame * 13u) % 31u) - 15;
    int32_t base = tag == 1 ? -14000 : 10000;
    return (int16_t)(base + step * 20);
}

static void fill_pcm(int16_t *pcm, int tag, uint32_t frames) {
    for (uint32_t frame = 0; frame < frames; ++frame) {
        int16_t sample = tagged_sample(tag, frame);
        pcm[frame * CHANNELS] = sample;
        pcm[frame * CHANNELS + 1] = sample;
    }
}

static int wait_done(WAVEHDR *header, DWORD timeout_ms) {
    ULONGLONG begin = GetTickCount64();
    while ((header->dwFlags & WHDR_DONE) == 0) {
        if (GetTickCount64() - begin >= timeout_ms) return 0;
        Sleep(1);
    }
    return 1;
}

int main(int argc, char **argv) {
    WAVEFORMATEX format;
    memset(&format, 0, sizeof(format));
    format.wFormatTag = WAVE_FORMAT_PCM;
    format.nChannels = CHANNELS;
    format.nSamplesPerSec = RATE;
    format.wBitsPerSample = 16;
    format.nBlockAlign = (WORD)(CHANNELS * sizeof(int16_t));
    format.nAvgBytesPerSec = RATE * format.nBlockAlign;

    HWAVEOUT output = NULL;
    if (waveOutOpen(&output, WAVE_MAPPER, &format, 0, 0, CALLBACK_NULL) != MMSYSERR_NOERROR)
        return 10;

    int16_t *reset_pcm = (int16_t *)malloc((size_t)RESET_FRAMES * CHANNELS * sizeof(int16_t));
    int16_t *reuse_pcm = (int16_t *)malloc((size_t)REUSE_FRAMES * CHANNELS * sizeof(int16_t));
    if (!reset_pcm || !reuse_pcm) {
        free(reset_pcm);
        free(reuse_pcm);
        waveOutClose(output);
        return 11;
    }
    fill_pcm(reset_pcm, 1, RESET_FRAMES);
    fill_pcm(reuse_pcm, 2, REUSE_FRAMES);

    WAVEHDR reset_header, reuse_header;
    int reset_prepared = 0, reuse_prepared = 0;
    memset(&reset_header, 0, sizeof(reset_header));
    memset(&reuse_header, 0, sizeof(reuse_header));
    reset_header.lpData = (LPSTR)reset_pcm;
    reset_header.dwBufferLength = RESET_FRAMES * CHANNELS * sizeof(int16_t);
    if (waveOutPrepareHeader(output, &reset_header, sizeof(reset_header)) != MMSYSERR_NOERROR)
        goto fail;
    reset_prepared = 1;
    if (waveOutWrite(output, &reset_header, sizeof(reset_header)) != MMSYSERR_NOERROR)
        goto fail;

    Sleep(40);
    if ((reset_header.dwFlags & WHDR_DONE) != 0 || waveOutReset(output) != MMSYSERR_NOERROR ||
        !wait_done(&reset_header, 1000))
        goto fail;
    if (waveOutUnprepareHeader(output, &reset_header, sizeof(reset_header)) != MMSYSERR_NOERROR)
        goto fail;
    reset_prepared = 0;

    if (argc > 1 && strcmp(argv[1], "--reset-close") == 0) {
        if (waveOutClose(output) != MMSYSERR_NOERROR) {
            waveOutReset(output);
            waveOutClose(output);
            goto fail_closed;
        }
        free(reset_pcm);
        free(reuse_pcm);
        return 0;
    }

    reuse_header.lpData = (LPSTR)reuse_pcm;
    reuse_header.dwBufferLength = REUSE_FRAMES * CHANNELS * sizeof(int16_t);
    if (waveOutPrepareHeader(output, &reuse_header, sizeof(reuse_header)) != MMSYSERR_NOERROR)
        goto fail;
    reuse_prepared = 1;
    if (waveOutWrite(output, &reuse_header, sizeof(reuse_header)) != MMSYSERR_NOERROR ||
        !wait_done(&reuse_header, 5000))
        goto fail;
    if (waveOutUnprepareHeader(output, &reuse_header, sizeof(reuse_header)) != MMSYSERR_NOERROR)
        goto fail;
    reuse_prepared = 0;

    if (waveOutClose(output) != MMSYSERR_NOERROR) {
        waveOutReset(output);
        waveOutClose(output);
        goto fail_closed;
    }
    free(reset_pcm);
    free(reuse_pcm);
    return 0;

fail:
    waveOutReset(output);
    if (reuse_prepared) waveOutUnprepareHeader(output, &reuse_header, sizeof(reuse_header));
    if (reset_prepared) waveOutUnprepareHeader(output, &reset_header, sizeof(reset_header));
    waveOutClose(output);
fail_closed:
    free(reset_pcm);
    free(reuse_pcm);
    return 13;
}
