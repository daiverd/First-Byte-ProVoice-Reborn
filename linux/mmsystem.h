/* winmm for the Linux build: the structures are real (GetFontWaveFormat fills
   a WAVEFORMATEX), every device call answers "no device" and the mmio WAV
   writer refuses, since rendering goes through GetPCMdata. */
#ifndef FBV_COMPAT_MMSYSTEM_H
#define FBV_COMPAT_MMSYSTEM_H
#include "windows.h"

#define WAVE_FORMAT_PCM 1
#define WAVE_MAPPER ((UINT)-1)
#define WAVECAPS_VOLUME 0x0004
#define MMSYSERR_NOERROR 0
#define MMSYSERR_BADDEVICEID 2
#define MMSYSERR_ALLOCATED 4
#define MMSYSERR_INVALHANDLE 5
#define MMSYSERR_NODRIVER 6
#define MMSYSERR_NOMEM 7
#define MMSYSERR_HANDLEBUSY 12
#define WAVERR_BADFORMAT 32
#define WAVERR_STILLPLAYING 33
#define WOM_OPEN 0x3BB
#define WOM_CLOSE 0x3BC
#define WOM_DONE 0x3BD
#define CALLBACK_FUNCTION 0x00030000
#define CALLBACK_THREAD 0x00020000
#define TIME_ONESHOT 0
#define TIME_PERIODIC 1
#define MMIO_CREATE 0x1000
#define MMIO_WRITE 0x0001
#define MMIO_ALLOCBUF 0x00010000
#define MMIO_CREATERIFF 0x0020

typedef DWORD FOURCC;
#define mmioFOURCC(a, b, c, d) ((DWORD)(BYTE)(a) | ((DWORD)(BYTE)(b) << 8) | ((DWORD)(BYTE)(c) << 16) | ((DWORD)(BYTE)(d) << 24))

#pragma pack(push, 1)
typedef struct { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign; } WAVEFORMAT;
typedef struct { WAVEFORMAT wf; WORD wBitsPerSample; } PCMWAVEFORMAT;
typedef struct {
    WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec;
    WORD nBlockAlign, wBitsPerSample, cbSize;
} WAVEFORMATEX;
#pragma pack(pop)
typedef WAVEFORMATEX *LPWAVEFORMATEX;

typedef struct wavehdr_tag {
    LPSTR lpData; DWORD dwBufferLength, dwBytesRecorded; DWORD_PTR dwUser;
    DWORD dwFlags, dwLoops; struct wavehdr_tag *lpNext; DWORD_PTR reserved;
} WAVEHDR, *LPWAVEHDR;
typedef struct {
    WORD wMid, wPid; UINT vDriverVersion; CHAR szPname[32];
    DWORD dwFormats; WORD wChannels, wReserved1; DWORD dwSupport;
} WAVEOUTCAPSA;
typedef struct { FOURCC ckid; DWORD cksize; FOURCC fccType; DWORD dwDataOffset, dwFlags; } MMCKINFO;
typedef struct { UINT wPeriodMin, wPeriodMax; } TIMECAPS;
typedef void (CALLBACK *LPTIMECALLBACK)(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR a, DWORD_PTR b);

UINT     WINAPI waveOutGetNumDevs(void);
MMRESULT WINAPI waveOutGetDevCapsA(UINT_PTR id, WAVEOUTCAPSA *caps, UINT size);
MMRESULT WINAPI waveOutOpen(HWAVEOUT *h, UINT id, const WAVEFORMATEX *fmt, DWORD_PTR cb, DWORD_PTR inst, DWORD flags);
MMRESULT WINAPI waveOutClose(HWAVEOUT h);
MMRESULT WINAPI waveOutPrepareHeader(HWAVEOUT h, WAVEHDR *wh, UINT size);
MMRESULT WINAPI waveOutUnprepareHeader(HWAVEOUT h, WAVEHDR *wh, UINT size);
MMRESULT WINAPI waveOutWrite(HWAVEOUT h, WAVEHDR *wh, UINT size);
MMRESULT WINAPI waveOutPause(HWAVEOUT h);
MMRESULT WINAPI waveOutRestart(HWAVEOUT h);
MMRESULT WINAPI waveOutReset(HWAVEOUT h);
MMRESULT WINAPI waveOutGetVolume(HWAVEOUT h, LPDWORD v);
MMRESULT WINAPI waveOutSetVolume(HWAVEOUT h, DWORD v);
MMRESULT WINAPI waveOutGetID(HWAVEOUT h, UINT *id);

MMRESULT WINAPI timeGetDevCaps(TIMECAPS *tc, UINT size);
MMRESULT WINAPI timeBeginPeriod(UINT p);
MMRESULT WINAPI timeEndPeriod(UINT p);
DWORD    WINAPI timeGetTime(void);
UINT     WINAPI timeSetEvent(UINT delay, UINT res, LPTIMECALLBACK fn, DWORD_PTR user, UINT flags);
MMRESULT WINAPI timeKillEvent(UINT id);

HMMIO    WINAPI mmioOpenA(LPSTR path, LPVOID info, DWORD flags);
MMRESULT WINAPI mmioClose(HMMIO h, UINT flags);
LONG     WINAPI mmioWrite(HMMIO h, const char *buf, LONG n);
MMRESULT WINAPI mmioCreateChunk(HMMIO h, MMCKINFO *ck, UINT flags);
MMRESULT WINAPI mmioAscend(HMMIO h, MMCKINFO *ck, UINT flags);
#endif
