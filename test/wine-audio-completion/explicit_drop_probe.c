/* SPDX-License-Identifier: MIT */
#include <alsa/asoundlib.h>
#include <stdint.h>
#include <stdio.h>

int main(void) {
    snd_pcm_t *pcm = NULL;
    int rc = snd_pcm_open(&pcm, "default", SND_PCM_STREAM_PLAYBACK, 0);
    if (rc < 0) {
        printf("WINEALSA_EXPLICIT_DROP_PROBE=FAIL stage=open rc=%d\n", rc);
        return 21;
    }
    rc = snd_pcm_set_params(pcm, SND_PCM_FORMAT_S16_LE,
                            SND_PCM_ACCESS_RW_INTERLEAVED, 2, 48000, 1,
                            200000);
    if (rc < 0) {
        (void)snd_pcm_close(pcm);
        printf("WINEALSA_EXPLICIT_DROP_PROBE=FAIL stage=set_params rc=%d\n", rc);
        return 22;
    }
    rc = snd_pcm_prepare(pcm);
    if (rc < 0) {
        (void)snd_pcm_close(pcm);
        printf("WINEALSA_EXPLICIT_DROP_PROBE=FAIL stage=prepare rc=%d\n", rc);
        return 23;
    }
    int16_t samples[480 * 2];
    for (unsigned i = 0; i < 480 * 2; i++) samples[i] = (int16_t)(i % 97);
    snd_pcm_sframes_t written = snd_pcm_writei(pcm, samples, 480);
    if (written <= 0) {
        (void)snd_pcm_drop(pcm);
        (void)snd_pcm_close(pcm);
        printf("WINEALSA_EXPLICIT_DROP_PROBE=FAIL stage=write rc=%lld\n",
               (long long)written);
        return 24;
    }
    snd_pcm_state_t before = snd_pcm_state(pcm);
    if (before == SND_PCM_STATE_PREPARED) {
        rc = snd_pcm_start(pcm);
        if (rc < 0) {
            (void)snd_pcm_drop(pcm);
            (void)snd_pcm_close(pcm);
            printf("WINEALSA_EXPLICIT_DROP_PROBE=FAIL stage=start rc=%d\n", rc);
            return 25;
        }
        before = snd_pcm_state(pcm);
    }
    snd_pcm_sframes_t delay_before = 0;
    snd_pcm_sframes_t avail_before = snd_pcm_avail_update(pcm);
    int delay_rc = snd_pcm_delay(pcm, &delay_before);
    int drop_rc = snd_pcm_drop(pcm);
    snd_pcm_state_t after = snd_pcm_state(pcm);
    int close_rc = snd_pcm_close(pcm);
    printf("WINEALSA_EXPLICIT_DROP_PROBE frames=%lld before_state=%d avail_before=%lld delay_rc=%d delay_before=%lld drop_rc=%d after_state=%d close_rc=%d\n",
           (long long)written, (int)before, (long long)avail_before, delay_rc,
           (long long)delay_before, drop_rc, (int)after, close_rc);
    if (drop_rc != 0 || close_rc != 0 || before != SND_PCM_STATE_RUNNING ||
        after == SND_PCM_STATE_RUNNING || written >= 9600) {
        printf("WINEALSA_EXPLICIT_DROP_PROBE=FAIL stage=assert\n");
        return 26;
    }
    printf("WINEALSA_EXPLICIT_DROP_NEGATIVE_CONTROL=PASS\n");
    return 0;
}
