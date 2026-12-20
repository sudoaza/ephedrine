CC      ?= gcc
CLANG   ?= clang
ARCH    := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')

CFLAGS     := -std=gnu11 -O2 -g -Wall -Wextra -Werror -Iinclude
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -Iinclude -Wall -Wextra -Werror

BUILD_DIR := build
TARGET    := $(BUILD_DIR)/ephedrine
BPF_OBJ   := $(BUILD_DIR)/sensor.bpf.o

SRCS := \
	src/main.c \
	src/core.c \
	src/kmem.c \
	src/detectors/cross_view.c \
	src/detectors/kernel_integrity.c \
	src/detectors/persistence.c \
	src/detectors/behavioral.c \
	src/detectors/out_of_band.c

OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SRCS)) $(BUILD_DIR)/embed_bpf.o

.PHONY: all dynamic clean lab

LAB_KVER   ?= $(shell uname -r)
LAB_KDIR   ?= /usr/lib/modules/$(LAB_KVER)/build
LAB_KERNEL ?= lab/kernel/usr/lib/modules/$(LAB_KVER)/vmlinuz
LAB_LOG    ?= lab/results/latest.raw.log

# Default: single 100% static self-contained binary (zero .so, zero external files)
all: $(TARGET)

# Fallback for environments without static libc.a
dynamic: $(OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $(TARGET) $^

$(BPF_OBJ): src/bpf/sensor.bpf.c include/eph_events.h
	@mkdir -p $(dir $@)
	$(CLANG) $(BPF_CFLAGS) -c -o $@ $<

$(BUILD_DIR)/embed_bpf.o: src/bpf/embed_bpf.S $(BPF_OBJ)
	@mkdir -p $(dir $@)
	$(CC) -c -o $@ $<

$(BUILD_DIR)/%.o: src/%.c include/ephedrine.h include/eph_events.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

$(TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -static -o $@ $^

clean:
	rm -rf $(BUILD_DIR)

lab: $(TARGET)
	@mkdir -p lab/results
	$(MAKE) -C lab/testmod KDIR=$(LAB_KDIR)
	KVER=$(LAB_KVER) bash lab/build_rootfs.sh
	timeout 240 qemu-system-x86_64 -enable-kvm -cpu host -m 1024 -smp 2 \
		-nographic -no-reboot \
		-kernel $(LAB_KERNEL) \
		-append "console=ttyS0 root=/dev/vda rw init=/init panic=-1 loglevel=4" \
		-drive file=lab/rootfs.ext4,format=raw,if=virtio > $(LAB_LOG) 2>&1
	@grep -E 'VERIFY|ASSERT|SUMMARY' $(LAB_LOG)
