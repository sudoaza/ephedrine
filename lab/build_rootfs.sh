#!/bin/bash
# Build the disposable validation VM root filesystem (ext4 image) without root.
# Copies the minimal userland closure from the host, the static ephedrine binary,
# the benign fixture module, and the init script.
set -euo pipefail

LAB=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$LAB/.." && pwd)
ROOT=$LAB/rootfs
IMG=$LAB/rootfs.ext4
KVER=${KVER:-$(uname -r)}

rm -rf "$ROOT" "$IMG"
mkdir -p "$ROOT"/{usr/bin,usr/lib,usr/lib64,proc,sys,dev,tmp,run,root,etc,opt/ephedrine,opt/lab}
ln -s usr/bin "$ROOT/bin"
ln -s usr/bin "$ROOT/sbin"

# Copy an executable plus its full shared-library closure, keeping host paths.
copy_bin() {
	local bin=$1
	cp -L --parents "$bin" "$ROOT"
	ldd "$bin" | awk '/=>/ {print $3} /ld-linux/ {print $1}' | while read -r lib; do
		[ -n "$lib" ] && cp -L --parents "$lib" "$ROOT"
	done
}

for b in bash sleep cat cp mkdir rm ls chmod mount kmod; do
	copy_bin "$(readlink -f "$(command -v "$b")")"
done
ln -s kmod "$ROOT/usr/bin/insmod"

# Static ephedrine (no shared-library closure needed) and the benign fixture.
cp "$REPO/build/ephedrine" "$ROOT/opt/ephedrine/ephedrine"
cp "$LAB/testmod/eph_testhide.ko" "$ROOT/opt/eph_testhide.ko"

# Payload used by the planted-artifact phase (benign no-op shared object).
echo 'void eph_noop(void) {}' | gcc -shared -fPIC -x c -o "$ROOT/opt/lab/evil.so" -

# Minimal benign userland fixtures for eBPF (T8, TripleCross/Boopkit) and
# io_uring (T10, RingReaper/Curing) rootkit classes.
gcc -static -O2 -x c -o "$ROOT/opt/lab/eph_fixture_user" - <<'EOF'
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <linux/io_uring.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 2) return 1;
	if (strcmp(argv[1], "ebpf") == 0) {
		struct bpf_insn prog[] = {
			{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0 },
			{ .code = BPF_JMP | BPF_EXIT },
		};
		union bpf_attr attr;
		memset(&attr, 0, sizeof(attr));
		attr.prog_type = BPF_PROG_TYPE_TRACEPOINT;
		attr.insn_cnt = 2;
		attr.insns = (uint64_t)(uintptr_t)prog;
		attr.license = (uint64_t)(uintptr_t)"GPL";
		int fd = (int)syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
		if (fd < 0) { perror("bpf"); return 2; }
		pause();
		return 0;
	}
	if (strcmp(argv[1], "iouring") == 0) {
		struct io_uring_params p;
		memset(&p, 0, sizeof(p));
		int fd = (int)syscall(SYS_io_uring_setup, 8, &p);
		if (fd < 0) { perror("io_uring_setup"); return 2; }
		if (argc >= 3 && strcmp(argv[2], "enter") == 0) {
			(void)syscall(SYS_io_uring_enter, fd, 16, 0, 0, NULL, 0);
			return 0;
		}
		pause();
		return 0;
	}
	return 1;
}
EOF

cp "$LAB/init.sh" "$ROOT/init"
chmod 755 "$ROOT/init"

truncate -s 256M "$IMG"
mkfs.ext4 -q -F -d "$ROOT" "$IMG"
echo "built $IMG for kernel $KVER"
