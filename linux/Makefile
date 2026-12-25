# The engine as a 32-bit Linux program, rendering to memory (provoice_say).
# linux/windows.h, mmsystem.h and process.h stand in for the Win32 headers,
# and linux/win32.c for the calls (see its header comment); src/ is
# unchanged. Build on i386, or with -m32 and a 32-bit libc. Static, so the
# program runs on an x86-64 system with no 32-bit libraries installed.
#
#   make -C linux            -> linux/provoice_say
CC ?= cc
CFLAGS ?= -O2
CFLAGS += -fshort-wchar -Wall -Wno-unused-function -Wno-pointer-sign
LDFLAGS += -static

SRCS = provoice_say.c win32.c $(wildcard ../src/*.c) ../standalone/globals.c

provoice_say: $(SRCS) windows.h mmsystem.h process.h ../include/fbv.h ../include/globals.h
	$(CC) $(CFLAGS) -I. -I../include -o $@ $(SRCS) $(LDFLAGS)

clean:
	rm -f provoice_say

.PHONY: clean
