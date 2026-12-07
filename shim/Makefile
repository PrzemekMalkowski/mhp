CFLAGS ?= -O2 -g
CFLAGS += -fPIC -fno-omit-frame-pointer -Wall -Wextra -std=gnu11
SO = -shared -Wl,-Bsymbolic-functions
LIBS = -lm -lpthread -ldl

../bin/libmhp.so: mhp_preload.c mhp_ring.h
	mkdir -p ../bin
	$(CC) $(CFLAGS) $(SO) -o $@ mhp_preload.c $(LIBS)

# Release (goreleaser): libmhp.so per architecture on an x86_64 host, arm64 with a cross compiler
# (gcc-aarch64-linux-gnu). Build on the oldest glibc you want to support: the cross compiler links against its own.
CC_amd64 ?= $(CC)
CC_arm64 ?= aarch64-linux-gnu-gcc
release: ../bin/amd64/libmhp.so ../bin/arm64/libmhp.so

../bin/%/libmhp.so: mhp_preload.c mhp_ring.h
	mkdir -p $(@D)
	$(CC_$*) $(CFLAGS) $(SO) -o $@ mhp_preload.c $(LIBS)

../bin/mhp_selftest: selftest.c
	$(CC) -O1 -g -fno-omit-frame-pointer -pthread -o $@ selftest.c

clean:
	rm -rf ../bin/libmhp.so ../bin/amd64 ../bin/arm64 ../bin/mhp_selftest

.PHONY: release clean
