/* SPDX-License-Identifier: MIT */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const int16_t tag_base[6] = {0, -14000, -8000, -2000, 4000, 10000};
static const char marker_path[] = "Z:\\tmp\\kwfex-wine-lifecycle.signal";

static int16_t tagged_sample(unsigned tag, uint32_t frame) {
    int32_t step = (int32_t)((frame * 13u) % 31u) - 15;
    return (int16_t)(tag_base[tag] + step * 20);
}

static int write_lifecycle_marker(const char *kind, unsigned tag) {
    HANDLE file = CreateFileA(marker_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return (int)GetLastError();
    char line[64];
    int length = snprintf(line, sizeof(line), "%s tag=%u\n", kind, tag);
    DWORD written = 0;
    BOOL ok = length > 0 && (size_t)length < sizeof(line) &&
              WriteFile(file, line, (DWORD)length, &written, NULL) &&
              written == (DWORD)length && FlushFileBuffers(file);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    return (int)error;
}

static int wait_for_header(WAVEHDR *header, DWORD timeout_ms) {
    ULONGLONG start = GetTickCount64();
    while ((header->dwFlags & WHDR_DONE) == 0) {
        if (GetTickCount64() - start >= timeout_ms) return 1;
        Sleep(1);
    }
    return 0;
}

static int open_output(HWAVEOUT *out) {
    WAVEFORMATEX format;
    memset(&format, 0, sizeof(format));
    format.wFormatTag = WAVE_FORMAT_PCM;
    format.nChannels = 2;
    format.nSamplesPerSec = 48000;
    format.wBitsPerSample = 16;
    format.nBlockAlign = (WORD)(format.nChannels * format.wBitsPerSample / 8);
    format.nAvgBytesPerSec = format.nSamplesPerSec * format.nBlockAlign;
    return (int)waveOutOpen(out, WAVE_MAPPER, &format, 0, 0, CALLBACK_NULL);
}

static int play_natural_clip(unsigned tag, uint32_t frames) {
    HWAVEOUT out = NULL;
    MMRESULT open_rc = (MMRESULT)open_output(&out);
    if (open_rc != MMSYSERR_NOERROR) {
        printf("WINE_LIFECYCLE_ERROR phase=open tag=%u rc=%u\n", tag, open_rc);
        return 10;
    }

    uint32_t sample_count = frames * 2u;
    int16_t *pcm = (int16_t *)malloc((size_t)sample_count * sizeof(*pcm));
    if (!pcm) {
        waveOutClose(out);
        return 11;
    }
    for (uint32_t frame = 0; frame < frames; frame++) {
        int16_t value = tagged_sample(tag, frame);
        pcm[frame * 2u] = value;
        pcm[frame * 2u + 1u] = value;
    }

    WAVEHDR header;
    memset(&header, 0, sizeof(header));
    header.lpData = (LPSTR)pcm;
    header.dwBufferLength = sample_count * (DWORD)sizeof(*pcm);
    MMRESULT prepare_rc = waveOutPrepareHeader(out, &header, sizeof(header));
    MMRESULT write_rc = prepare_rc == MMSYSERR_NOERROR ?
        waveOutWrite(out, &header, sizeof(header)) : prepare_rc;
    int timed_out = write_rc == MMSYSERR_NOERROR ? wait_for_header(&header, 5000) : 0;
    int done = (header.dwFlags & WHDR_DONE) != 0;
    MMRESULT unprepare_rc = done ? waveOutUnprepareHeader(out, &header, sizeof(header)) :
        MMSYSERR_NOERROR;
    int marker_rc = (done && write_rc == MMSYSERR_NOERROR &&
                     unprepare_rc == MMSYSERR_NOERROR) ?
        write_lifecycle_marker("NATURAL_COMPLETE", tag) : ERROR_INVALID_DATA;
    if(marker_rc==0) {
        printf("WINE_LIFECYCLE_NATURAL_CLOSE_BEGIN tag=%u\n",tag);
        fflush(stdout);
    }
    MMRESULT close_rc = waveOutClose(out);

    printf("WINE_LIFECYCLE_CLIP tag=%u expected_frames=%u submitted=%u done=%u timed_out=%d marker_rc=%d unprepare_rc=%u close_rc=%u\n",
           tag, frames, write_rc == MMSYSERR_NOERROR, done, timed_out, marker_rc,
           unprepare_rc, close_rc);
    fflush(stdout);
    free(pcm);
    if (write_rc != MMSYSERR_NOERROR || !done || timed_out || marker_rc != 0 ||
        unprepare_rc != MMSYSERR_NOERROR || close_rc != MMSYSERR_NOERROR) return 12;
    return 0;
}

static int play_reset_clip(unsigned tag, uint32_t frames) {
    HWAVEOUT out = NULL;
    MMRESULT open_rc = (MMRESULT)open_output(&out);
    if (open_rc != MMSYSERR_NOERROR) {
        printf("WINE_LIFECYCLE_ERROR phase=reset_open tag=%u rc=%u\n", tag, open_rc);
        return 20;
    }

    uint32_t sample_count = frames * 2u;
    int16_t *pcm = (int16_t *)malloc((size_t)sample_count * sizeof(*pcm));
    if (!pcm) {
        waveOutClose(out);
        return 21;
    }
    for (uint32_t frame = 0; frame < frames; frame++) {
        int16_t value = tagged_sample(tag, frame);
        pcm[frame * 2u] = value;
        pcm[frame * 2u + 1u] = value;
    }

    WAVEHDR header;
    memset(&header, 0, sizeof(header));
    header.lpData = (LPSTR)pcm;
    header.dwBufferLength = sample_count * (DWORD)sizeof(*pcm);
    MMRESULT prepare_rc = waveOutPrepareHeader(out, &header, sizeof(header));
    MMRESULT write_rc = prepare_rc == MMSYSERR_NOERROR ?
        waveOutWrite(out, &header, sizeof(header)) : prepare_rc;
    if (write_rc != MMSYSERR_NOERROR) {
        waveOutUnprepareHeader(out, &header, sizeof(header));
        waveOutClose(out);
        free(pcm);
        return 22;
    }

    Sleep(40);
    int active_before = (header.dwFlags & WHDR_DONE) == 0;
    int marker_rc = active_before ? write_lifecycle_marker("EXPLICIT_RESET_BEGIN", tag) :
        ERROR_INVALID_DATA;
    if(marker_rc==0) {
        printf("WINE_LIFECYCLE_RESET_BEGIN tag=%u\n",tag);
        fflush(stdout);
    }
    ULONGLONG reset_start = GetTickCount64();
    MMRESULT reset_rc = waveOutReset(out);
    ULONGLONG reset_ms = GetTickCount64() - reset_start;
    int marker_end_rc = write_lifecycle_marker("EXPLICIT_RESET_END", tag);
    int done_after = (header.dwFlags & WHDR_DONE) != 0;
    MMRESULT unprepare_rc = done_after ? waveOutUnprepareHeader(out, &header, sizeof(header)) :
        MMSYSERR_ERROR;
    MMRESULT close_rc = waveOutClose(out);

    printf("WINE_LIFECYCLE_RESET tag=%u expected_frames=%u submitted=1 active_before=%d done_after=%d marker_rc=%d reset_rc=%u reset_latency_ms=%llu marker_end_rc=%d unprepare_rc=%u close_rc=%u\n",
           tag, frames, active_before, done_after, marker_rc, reset_rc,
           (unsigned long long)reset_ms, marker_end_rc, unprepare_rc, close_rc);
    fflush(stdout);
    free(pcm);
    if (!active_before || marker_rc != 0 || reset_rc != MMSYSERR_NOERROR ||
        marker_end_rc != 0 ||
        !done_after || unprepare_rc != MMSYSERR_NOERROR || close_rc != MMSYSERR_NOERROR)
        return 23;
    return 0;
}

int main(void) {
    static const struct { unsigned tag; uint32_t frames; } natural[] = {
        {1, 600}, {2, 1337}, {3, 4800}, {4, 7200}
    };
    if (waveOutGetNumDevs() == 0) {
        puts("WINE_LIFECYCLE_ERROR phase=no_waveout_device");
        return 2;
    }
    printf("WINE_LIFECYCLE_BEGIN rate=48000 channels=2 format=S16_LE natural_clips=4 reset_clips=1\n");
    fflush(stdout);
    for (size_t i = 0; i < sizeof(natural) / sizeof(natural[0]); i++) {
        int rc = play_natural_clip(natural[i].tag, natural[i].frames);
        if (rc != 0) return rc;
    }
    int reset_rc = play_reset_clip(5, 24000);
    if (reset_rc != 0) return reset_rc;
    printf("WINE_LIFECYCLE_EXIT status=0 natural_clips=4 reset_clips=1\n");
    fflush(stdout);
    return 0;
}
