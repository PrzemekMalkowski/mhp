# Builds the eBPF objects embedded into mhp (internal/ebpf), for both x86-64 and arm64 on either machine: the
# objects are per architecture (register access), Go embeds the one for GOARCH. Needs clang and the libbpf headers
# (libbpf-dev / libbpf-devel). x86/vmlinux.h and arm64/vmlinux.h are committed (arm64: libbpf/vmlinux.h, 6.19);
# `make vmlinux` regenerates this machine's one with bpftool.
ARCHS := x86 arm64
goarch_x86 := amd64
goarch_arm64 := arm64
OUT := ../internal/ebpf
OBJS := $(foreach a,$(ARCHS),$(foreach p,memtrace memtrace_legacy faults,$(OUT)/$(p)_$(goarch_$(a)).bpf.o))
BPFCFLAGS := -O2 -g -Wall -Wno-missing-declarations -target bpf

all: $(OBJS)

# $(1): libbpf's arch name. The legacy tracer is for kernels without session uprobes (Linux < 6.13): entry and
# return probes.
define arch_rules
$(OUT)/%_$(goarch_$(1)).bpf.o: %.bpf.c $(1)/vmlinux.h
	clang $(BPFCFLAGS) -D__TARGET_ARCH_$(1) -I$(1) -c $$< -o $$@
	llvm-strip -g $$@ 2>/dev/null || true

$(OUT)/memtrace_legacy_$(goarch_$(1)).bpf.o: memtrace.bpf.c $(1)/vmlinux.h
	clang $(BPFCFLAGS) -D__TARGET_ARCH_$(1) -DNO_SESSION -I$(1) -c $$< -o $$@
	llvm-strip -g $$@ 2>/dev/null || true
endef
$(foreach a,$(ARCHS),$(eval $(call arch_rules,$(a))))

HOST := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $(HOST)/vmlinux.h

clean:
	rm -f $(OBJS)

.PHONY: all vmlinux clean
