/* provoice_say: the recompiled ProVoice engine, rendering to a WAV on stdout.

     provoice_say [-p ms] [-s speed] [-t pitch] VOICE < text

   Text is read from stdin as ANSI (Windows-1252) bytes, up to EOF. The
   rendering is upstream test/speak.c's `-o` path: sentence by sentence,
   TextToPhonetics then OpenBackend / GetPCMdata, in the voice's own format
   (8- or 16-bit mono). -p is parameter 22, the sentence pause: -1 (the
   default here) is the original engine's own; -s and -t are parameters 3
   and 2 (speed, pitch: -5..15, 5 = the voice's default). Voices are in
   $PROVOICE_ROOT/Voices (default /opt/provoice/Voices).

   Exit 0 with audio; 1 if the voice cannot be opened or rendering fails;
   2 for usage. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../include/fbv.h"

HINSTANCE fbv_engine_instance(void);

static char *read_all(FILE *f)
{
    size_t cap = 4096, n = 0;
    char *buf = malloc(cap);
    for (;;) {
        if (n + 1 >= cap)
            buf = realloc(buf, cap *= 2);
        size_t r = fread(buf + n, 1, cap - n - 1, f);
        if (!r)
            break;
        n += r;
    }
    buf[n] = 0;
    return buf;
}

static void put32(BYTE *p, DWORD v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }

int main(int argc, char **argv)
{
    LONG pause = -1, speed = 5, pitch = 5;
    int a = 1;
    while (a + 1 < argc && argv[a][0] == '-' && argv[a][1] && !argv[a][2]) {
        LONG v = atol(argv[a + 1]);
        switch (argv[a][1]) {
        case 'p': pause = v; break;
        case 's': speed = v; break;
        case 't': pitch = v; break;
        default:  goto usage;
        }
        a += 2;
    }
    if (argc - a != 1) {
usage:
        fprintf(stderr, "usage: provoice_say [-p ms] [-s speed] [-t pitch] VOICE < text\n");
        return 2;
    }

    DllMain(fbv_engine_instance(), 1, NULL);

    char voice[256];
    snprintf(voice, sizeof voice, "%s", argv[a]);        /* the engine upper-cases it in place */
    char *text = read_all(stdin);

    BYTE *scb = OpenSpeech(NULL, 8, voice);              /* 8: errors as codes, no message boxes */
    int status = scb ? SpeechStatus(scb) : -112;
    if (status < 0 && status != -200) {                  /* -200: voice without its dictionary */
        fprintf(stderr, "cannot open voice %s (error %d)\n", argv[a], status);
        return 1;
    }
    if (SetSpeechParameter(scb, 22, pause) || SetSpeechParameter(scb, 3, speed)
        || SetSpeechParameter(scb, 2, pitch)) {
        fprintf(stderr, "parameter out of range\n");
        return 2;
    }

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    GetFontWaveFormat(scb, &wf);

    size_t cap = 1 << 20, len = 0;
    BYTE *pcm = malloc(cap);
    static BYTE buf[32768];
    int r = 0;
    for (char *s = NextSentence(scb, text); s; s = NextSentence(scb, NULL)) {
        char *phon = TextToPhonetics(scb, s, 0);
        if (!phon)
            continue;
        if ((r = OpenBackend(scb, phon)) == 0) {
            LONG n;
            while ((n = GetPCMdata(scb, buf, sizeof buf)) > 0) {
                if (len + n > cap)
                    pcm = realloc(pcm, cap = (cap + n) * 2);
                memcpy(pcm + len, buf, n);
                len += n;
            }
            CloseBackend(scb);
        } else
            fprintf(stderr, "rendering failed (error %d)\n", r);
        FreePhoneticsBuffer(phon);
        if (r)
            break;
    }
    CloseSpeech(scb);
    free(text);
    if (r)
        return 1;

    BYTE h[44];
    memcpy(h, "RIFF\0\0\0\0WAVEfmt \x10\0\0\0", 20);
    h[20] = 1; h[21] = 0;                                /* PCM */
    h[22] = (BYTE)wf.nChannels; h[23] = 0;
    put32(h + 24, wf.nSamplesPerSec);
    put32(h + 28, wf.nAvgBytesPerSec);
    h[32] = (BYTE)wf.nBlockAlign; h[33] = 0;
    h[34] = (BYTE)wf.wBitsPerSample; h[35] = 0;
    memcpy(h + 36, "data", 4);
    put32(h + 40, (DWORD)len);
    put32(h + 4, (DWORD)(36 + len));
    if (fwrite(h, 1, 44, stdout) != 44 || fwrite(pcm, 1, len, stdout) != len)
        return 1;
    return fflush(stdout) ? 1 : 0;
}
