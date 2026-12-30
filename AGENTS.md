# AGENTS.md

Guidance for coding agents working in the Ephedrine repository.

## Project Overview

Ephedrine is a self-contained C11 + eBPF Linux rootkit detection framework compiled into a single static binary (`build/ephedrine`) with zero external runtime dependencies for default native scans. Optional signed external receipts invoke `/usr/bin/openssl`.

## Architecture & Layout

- `include/ephedrine.h` — core types (`eph_ctx_t`, `eph_report_t`, `eph_detector_t`, `eph_kallsyms_t`), raw syscall helpers, `eph_fmt()`.
- `include/eph_events.h` — ABI shared between `src/bpf/sensor.bpf.c` and userspace (`struct eph_bpf_event`).
- `src/main.c` — CLI entry point only (argument parsing, orchestration, exit codes `0`/`1`/`2`/`3`).
- `src/core.c` — raw syscall I/O (`openat`, `getdents64`, `faccessat`, `kill`), `eph_strset_t`, built-in technique table `g_techniques[]`, `eph_ctx_init()` (loads `/proc/modules` and `/proc/kallsyms` once), detector orchestration, text/JSON report output.
- `src/btf.c` — bounded raw BTF type, member, variable, and callback layout reader.
- `src/hash.c` — SHA-256 integrity comparisons and regular-file hashing.
- `include/eph_dkom.h` — typed object-reading API.
- `src/kmem.c` — native `/proc/kcore`, ELF64 vmcore, and LiME (`EMiL`) memory reader + unstripped `vmlinux` symtab lookup.
- `src/detectors/` — 8 engines, including these modules:
  - `cross_view.c`
  - `kernel_integrity.c`
  - `persistence.c`
  - `behavioral.c` (includes native zero-libbpf eBPF loader & ringbuf consumer for `--watch`)
  - `out_of_band.c` and `dkom.c`
  - `platform.c`
  - `evidence.c`
  - `file_integrity.c`
- `src/bpf/sensor.bpf.c` & `src/bpf/embed_bpf.S` — tracepoint eBPF sensor embedded into the binary via `.incbin`.
- `data/techniques.yaml` & `data/rootkits.yaml` — reference taxonomy and rootkit corpus (not parsed at runtime).
- `lab/` — disposable QEMU/KVM validation lab (`testmod/eph_testhide.c`, `build_rootfs.sh`, `init.sh`).

## Coding & Design Rules

- **Strict build**: `make` compiles with `-std=gnu11 -O2 -g -Wall -Wextra -Werror -static`. Keep zero warnings.
- **No external runtime dependencies**: do not introduce `libbpf`, `libyaml`, Volatility, or dynamic library requirements for the default `all` target.
- **Raw syscalls for sensitive reads**: use `eph_raw_read_file`, `eph_raw_list_dir`, `eph_raw_path_exists`, `eph_raw_kill` in detectors rather than `fopen`/`opendir` (except where `cv_libc_vs_syscall_dir` intentionally compares libc `readdir()` against raw `getdents64`).
- **Read lookups once**: shared state (`/proc/modules`, `/proc/kallsyms`) is loaded once in `eph_ctx_init()` and passed via `const eph_ctx_t *ctx`. Do not re-parse them inside detectors.
- **Tight exemptions**: any false-positive exemption (e.g., `is_kernel_pseudo_module_sym` in `kernel_integrity.c`, `is_known_benign_preload` in `persistence.c`) must verify concrete system invariants (such as `/sys/module/<name>` absence or full install prefix) rather than trusting basenames alone.
- **Ownership decisions**: use the exact named symbol entry for table ownership. Conflicting addresses or ownership aliases make coverage incomplete. Nearest-symbol resolution is suitable for descriptive annotations, not ownership-based exclusions.
- **BTF callback coverage**: distinguish variable-backed typing from named-structure fallback in reports. Reject invalid nonzero references and modifier cycles while preserving valid void pointers, including modifier-qualified void. Missing or skipped coverage must remain incomplete, and alerts from other tables must be retained.
- **Keep `main.c` thin**: reusable logic belongs in `core.c`, `kmem.c`, or `src/detectors/`.

Run `make test` for unprivileged regression coverage, including OpenSSL-backed optional receipt tests. The legacy guest mechanism lab explicitly uses `--profile core`. `make` and `make dynamic` build the real embedded BPF sensor.

## Validation Lab Rules

- **Guest-only**: never `insmod` lab modules or write `/etc/ld.so.preload`, `/etc/udev/rules.d/99-eph.rules`, or `/etc/modprobe.d/eph.conf` on the host.
- **Benign fixtures only**: lab fixtures reproduce detection-relevant mechanisms (list-hide, no-op ftrace/kprobe, unnamed no-op BPF prog, `io_uring_setup`, `LD_PRELOAD`) with no malicious payload.
- **Run & verify**: `make lab LAB_KVER=<ver>` builds `ephedrine`, `eph_testhide.ko`, and `lab/rootfs.ext4`, boots QEMU/KVM, and prints `VERIFY`/`ASSERT`/`SUMMARY`. All assertions must pass (`fail=0`) and clean baseline must report `0` findings.
