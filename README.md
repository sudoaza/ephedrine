# Ephedrine

Ephedrine is a self-contained Linux rootkit detection framework written in C11 and eBPF. It compiles to a single static binary with zero runtime dependencies (no `libbpf`, no `libyaml`, no Volatility, no Python) and uses raw Linux syscalls (`openat`, `getdents64`, `faccessat`, `kill`, `bpf`, `perf_event_open`) to resist userland `LD_PRELOAD` interposition.

## Features

- **5 detection engines** covering techniques `T1`–`T13` (`data/techniques.yaml`):
  - `cross_view`: `/sys/module` vs `/proc/modules` (`cv_proc_sysfs_modules`), `cgroup.procs` vs `/proc` (`cv_proc_cgroup_procs`), libc `readdir()` vs raw `SYS_getdents64` (`cv_libc_vs_syscall_dir`).
  - `kernel_integrity`: `/proc/kallsyms` module ownership & rootkit signatures (`ki_kallsyms_modules`), taint/tracefs `enabled_functions`/debugfs `kprobes` (`ki_ftrace_kprobes_taint`), raw `SYS_bpf` program & map inventory (`ki_ebpf_inventory`).
  - `persistence`: `/etc/ld.so.preload`, process `LD_PRELOAD`/`LD_AUDIT`, suspicious `/proc/*/maps` (`pe_ld_preload`), udev/modprobe/modules-load/staged `.ko` (`pe_loader_paths`).
  - `behavioral`: `kthreadd` (PID 2) userland lineage (`bh_kthread_lineage`), `io_uring` fds, auditd rules & `/dev/kmsg` (`bh_audit_iouring_dmesg`), plus a native embedded eBPF tracepoint sensor (`--watch`).
  - `out_of_band`: native `/proc/kcore`, ELF64 vmcore, and LiME memory-dump reader (`src/kmem.c`) checking `sys_call_table` (`oob_syscall_table`), x86 function prologues (`oob_dispatcher_prologues`), and VFS/`seq_ops` tables (`oob_vfs_ops_integrity`).
- **Single static binary**: the compiled eBPF object (`sensor.bpf.o`) is embedded directly via `.incbin` (`src/bpf/embed_bpf.S`).

## Build

Requirements: `gcc` (with static libc for `make`, or use `make dynamic`) and `clang` (with BPF target).

```bash
make            # static binary -> build/ephedrine
make dynamic    # fallback if static libc.a is not installed
```

## Usage

```bash
sudo ./build/ephedrine                       # full scan (text output)
sudo ./build/ephedrine --json                # machine-readable JSON
sudo ./build/ephedrine --verbose             # include INFO findings (e.g. io_uring fds)
sudo ./build/ephedrine -e out_of_band        # run a single engine
sudo ./build/ephedrine -d oob_syscall_table  # run a single detector
sudo ./build/ephedrine --watch 30            # run embedded eBPF sensor for 30s
sudo ./build/ephedrine --memdump dump.lime --kallsyms ks.txt  # offline memory forensics
./build/ephedrine --list-detectors
./build/ephedrine --list-techniques
```

Exit codes: `0` clean / low-medium only, `1` runtime error, `2` one or more `HIGH`/`CRITICAL` findings.

## Validation Lab (QEMU/KVM)

The lab under `lab/` boots a disposable KVM guest with minimal, benign fixtures reproducing each active rootkit class in `data/rootkits.yaml`, runs a clean baseline scan, plants the fixtures, rescans, exercises `--watch`, and asserts `PASS`/`FAIL` for every expected detector.

**Never load lab fixtures or plant artifacts on your host.** They run only inside the guest VM.

### Prerequisites

- `qemu-system-x86_64` with `/dev/kvm`, `mkfs.ext4` (`e2fsprogs`)
- Kernel headers matching the guest kernel (`LAB_KVER`) and a matching `vmlinuz` at `LAB_KERNEL`

### Running the lab

```bash
make lab LAB_KVER=6.18.68-1-MANJARO
```

Optional overrides:
- `LAB_KDIR=/usr/lib/modules/<ver>/build`
- `LAB_KERNEL=/path/to/vmlinuz`
- `LAB_LOG=lab/results/custom.raw.log`

### What the lab tests today

| Rootkit class | Fixture | Techniques | Detectors asserted |
|---|---|---|---|
| Clean baseline | — | — | 0 findings |
| Diamorphine | `eph_testhide.ko` (`list_del`, `vfs_read` kprobe), signals `31/63/64`, `insmod` | T1, T7, T12, T13 | `cv_proc_sysfs_modules`, `ki_ftrace_kprobes_taint`, `--watch` |
| KoviD / PUMAKIT | `eph_testhide.ko` (`tcp4_seq_show` ftrace), `kill -CONT 666` | T6, T13 | `ki_ftrace_kprobes_taint`, `oob_dispatcher_prologues`, `--watch` |
| Reptile | udev `RUN+=`, modprobe `install`, `/tmp/rk.ko`, `call_usermodehelper` | T11, T12 | `pe_loader_paths`, `bh_kthread_lineage` |
| TripleCross / Boopkit | `/opt/lab/eph_fixture_user ebpf` (unnamed tracepoint BPF prog) | T8 | `ki_ebpf_inventory` |
| Azazel / Jynx2 | `/etc/ld.so.preload` + `LD_PRELOAD=/tmp/evil.so` | T9 | `pe_ld_preload` |
| RingReaper / Curing | `/opt/lab/eph_fixture_user iouring` + `iouring enter` | T10 | `bh_audit_iouring_dmesg` (`--verbose`), `--watch` |

## Adding a New Technique or Detector

1. Add the technique entry to `data/techniques.yaml` and `g_techniques[]` in `src/core.c`.
2. Implement `static int run_<name>(const eph_ctx_t *ctx, eph_report_t *report, eph_detector_result_t *res)` in the appropriate engine file under `src/detectors/`.
   - Reuse shared context loaded once in `eph_ctx_init()` (`ctx->proc_modules`, `ctx->kallsyms`).
   - Use `eph_raw_*` helpers for `/proc`, `/sys`, and `/etc` reads so libc interposition cannot blind the detector.
3. Register the detector in that file's `g_*_detectors[]` table and rebuild with `make`.

## Adding a New Rootkit Fixture to the Lab

1. Add the rootkit entry and expected detectors to `data/rootkits.yaml`.
2. Add a minimal, benign reproduction of its detection-relevant mechanism:
   - **Kernel-space**: extend `lab/testmod/eph_testhide.c` (keep it no-op / non-destructive).
   - **Userland**: add a mode to `/opt/lab/eph_fixture_user` in `lab/build_rootfs.sh` or plant a file in `plant()` inside `lab/init.sh`.
3. Add an `assert_match` check in `check_assertions()` in `lab/init.sh` and run `make lab`.
