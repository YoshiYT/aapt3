CC ?= clang
CFLAGS ?= -O3 -flto -mcpu=native -s
PREFIX ?= /data/data/com.termux/files/usr

all: aapt3

aapt3: aapt3.c
aapt3.c $(CC) $(CFLAGS) aapt3.c -o aapt3

install: aapt3
aapt3.c install -Dm755 aapt3 $(PREFIX)/bin/aapt3

clean:
aapt3.c rm -f aapt3
