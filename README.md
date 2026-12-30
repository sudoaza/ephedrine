# Ephedrine

Ephedrine is a Linux rootkit detection framework written in C11 and eBPF. Default scans use a single static binary with no libbpf, libyaml, Volatility, or Python runtime dependency and uses raw Linux syscalls (`openat`, `getdents64`, `faccessat`, `kill`, `bpf`, `perf_event_open`) to resist userland `LD_PRELOAD` interposition.

## Features

- **8 detection engines** collecting indicators associated with techniques `T1`–`T20` (`data/techniques.yaml`):
  - `cross_view`: `/sys/module` vs `/proc/modules` (`cv_proc_sysfs_modules`), `cgroup.procs` vs `/proc` (`cv_proc_cgroup_procs`), libc `readdir()` vs raw `SYS_getdents64` (`cv_libc_vs_syscall_dir`, applicable to the dynamic build).
  - `kernel_integrity`: `/proc/kallsyms` module ownership & rootkit signatures (`ki_kallsyms_modules`), taint/tracefs `enabled_functions`/debugfs `kprobes` (`ki_ftrace_kprobes_taint`), raw `SYS_bpf` program & map inventory (`ki_ebpf_inventory`).
  - `persistence`: `/etc/ld.so.preload`, process `LD_PRELOAD`/`LD_AUDIT`, suspicious `/proc/*/maps` (`pe_ld_preload`), udev/modprobe/modules-load/staged `.ko` (`pe_loader_paths`).
  - `behavioral`: `kthreadd` (PID 2) userland lineage (`bh_kthread_lineage`), `io_uring` fds, auditd rules & `/dev/kmsg` (`bh_audit_iouring_dmesg`), plus a native embedded eBPF tracepoint sensor (`--watch`).
  - `out_of_band`: native `/proc/kcore`, ELF64 vmcore, and LiME memory-dump reader (`src/kmem.c`) checking `sys_call_table` (`oob_syscall_table`), x86 function prologues (`oob_dispatcher_prologues`), and VFS/`seq_ops` tables (`oob_vfs_ops_integrity`).
  - `out_of_band` also includes typed offline task graph and credential consistency checks (`dkom_task_consistency`, `dkom_credential_integrity`, `dkom_module_integrity`), with acquisition-bound process-leader inventory comparison.
  - `platform`: boot security posture, firmware acquisition artifact/reference comparison, and virtualization context with explicit evidence limits.
  - `evidence`: optional pinned-key authentication of fresh external verifier receipts for boot, firmware, host, and telemetry scopes.
  - `file_integrity`: digest-pinned regular-file baselines and executable mapping provenance observations.
- **Single static binary**: the compiled eBPF object (`sensor.bpf.o`) is embedded directly via `.incbin` (`src/bpf/embed_bpf.S`).

## Build

Requirements include `gcc` with static libc for `make`, `clang` with the BPF target, Linux UAPI headers, and the build-time BPF helper headers provided by `libbpf-dev`. The executable has no libbpf runtime dependency. Debian and Ubuntu builds use the compiler multiarch include directory for Linux types. `BPF_CPPFLAGS` can supply additional include paths.

```bash
make            # static binary -> build/ephedrine
make dynamic    # dynamic binary -> build/dynamic/ephedrine
make test       # unprivileged tests, requires GCC, Python 3, and OpenSSL
```

## Usage

```bash
sudo ./build/ephedrine                       # full scan (text output)
sudo ./build/ephedrine --json                # machine-readable JSON with provenance
sudo ./build/ephedrine --profile core        # original 13 detectors
sudo ./build/ephedrine -e platform           # read-only platform observations
sudo ./build/ephedrine --verbose             # include INFO findings (e.g. io_uring fds)
sudo ./build/ephedrine -e out_of_band        # run a single engine
sudo ./build/ephedrine -d oob_syscall_table  # run a single detector
sudo ./build/ephedrine --watch 30            # run embedded eBPF sensor for 30s
sudo ./build/ephedrine --memdump dump.lime --kallsyms ks.txt --btf kernel.btf  # offline memory forensics
./build/ephedrine --list-detectors
./build/ephedrine --list-techniques
```

Exit code `0` means the selected checks completed without HIGH or CRITICAL findings. Code `1` indicates a CLI error or incomplete checks, code `2` indicates completed checks with alerts, and code `3` indicates alerts alongside incomplete checks. JSON reports expose `complete`, `exit_code`, and `source`. DEGRADED and ERROR results make a scan incomplete. SKIPPED marks an intentionally inapplicable diagnostic, currently the libc comparison in the static build.

Offline dumps require their saved kallsyms file and automatically select the memory and DKOM detectors. `--profile core` selects the original three memory checks. They never scan the analysis host's modules, processes, or persistence paths. Saved kallsyms without a dump also limits selection to memory detectors. Report metadata identifies offline acquisition rather than the analysis host's kernel. Supply symbols, raw BTF, and vmlinux from the same kernel and acquisition.

VFS checks prefer the BTF variable's actual type. When a variable is absent, a unique named structure (`file_operations`, `inode_operations`, or `seq_operations`) supplies the layout for the detector's fixed symbol profile. That fallback assumes the profile matches the acquired kernel. It establishes a structure layout, without independently binding that type to the named object. Reports distinguish variable-backed and fallback layouts and identify skipped tables. Only direct function-pointer members within the bounded object are read.

Table ownership comes from an exact named symbol lookup with consistent address and ownership metadata. Conflicting named records or nonzero same-address ownership aliases produce incomplete coverage. A named table with a redacted zero address is present but unavailable, so it also makes coverage incomplete. Tables owned by a loadable module are outside completed coverage and are reported with a skip reason. Other core tables continue to be checked, and their alerts are preserved. Missing types, unresolvable callback-member or pointer-target type references, and unavailable callback reads produce DEGRADED status. Valid direct and modifier-qualified void pointers remain ordinary non-callback fields. Live scans use `/sys/kernel/btf/vmlinux` by default. Offline scans require `--btf` from the matching acquisition.

The memory integrity checks currently support little-endian x86-64. LiME kernel-text translation can use a resolvable text mapping. `--page-table-root` additionally enables bounded x86-64 four-level physical page-table translation, including 4 KiB, 2 MiB, and 1 GiB mappings. Five-level paging and encrypted guest memory are unsupported. See [offline object checks](docs/dkom.md) for supported BTF layouts and inventory scope.

An optional vmlinux byte comparison reports completion counts and preserves differences as MEDIUM review findings. Kernel alternatives, ftrace, and livepatches legitimately modify runtime text. Verify build identity and authorized patch state before attributing a difference to malware. Live `/proc/kcore` is supplied by the kernel being examined. Acquisition provenance determines the trust boundary.

Watch mode emits consumer sequence numbers, a local boot identity when readable, periodic `SENSOR_HEARTBEAT` records, and JSON Lines with bounded, escaped process names and labels syscall-entry observations as attempts. It attaches every sensor tracepoint to online CPUs, rejects partial attachment, accounts for ring-buffer reservation losses, and emits a final `SENSOR_SUMMARY`. Watch exit code `0` means monitoring completed with no reported loss or pending data. It does not summarize event severities into scan alert codes. CPU hotplug during monitoring makes the sensor result incomplete and requires a sensor restart. Audit rule-file checks describe configuration presence and do not establish active kernel audit policy.

## Validation Lab (QEMU/KVM)

The lab under `lab/` boots a disposable KVM guest with benign fixtures for selected mechanisms in the corpus. Both clean and planted scans use identical verbosity. The host validator parses complete JSON reports, verifies the detector set and completion status, matches detector, technique, severity, and fixture artifact together, and checks watch readiness and loss accounting. Scanner errors, malformed or truncated output, incomplete memory checks, and failed assertions fail `make lab`. These mechanism fixtures do not establish coverage of every variant in `data/rootkits.yaml`.

**Never load lab fixtures or plant artifacts on your host.** They run only inside the guest VM.

### Prerequisites

- `qemu-system-x86_64` with `/dev/kvm`, `mkfs.ext4` (`e2fsprogs`)
- Kernel headers matching the guest kernel (`LAB_KVER`) and a matching `vmlinuz` at `LAB_KERNEL`
- Python 3 on the host for `lab/validate.py`, with no guest Python requirement
- Guest kallsyms addresses, `/proc/kcore`, tracing/debugfs, and kernel BTF readable for the asserted checks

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
3. Add a structured expectation to `lab/validate.py`, add regression cases to `tests/test_regressions.py`, and run `make test` and `make lab`.

The regression suite uses synthetic memory images, BTF, isolated filesystem trees, ephemeral signature keys, and mocked watch syscalls. It never loads a kernel module, attaches BPF, or plants host persistence. Test-only sensor placeholders are linked only into those harnesses. Production builds always embed the compiled sensor. CI builds the static and dynamic executables and runs this suite. The privileged guest lab is a separate validation step.

Additional evidence and integrity checks are documented in [platform evidence](docs/platform.md), [signed verifier receipts](docs/evidence.md), and [file integrity](docs/file-integrity.md). Each detector result includes `source`, `verification`, `coverage`, and `observed_at`. Acquisition labels and caller-provided metadata are recorded as assertions. A completed check supports only its stated scope. SKIPPED checks remain visible and do not establish that the corresponding threat class was assessed.

The `all` profile is the default. The `core` profile preserves the original 13-detector scope for the existing disposable mechanism lab. New DKOM, platform, receipt, and file checks have separate synthetic regression fixtures. The native platform collector does not verify TPM quotes, replay measured-boot logs, read arbitrary installed SPI flash, or attest a host from inside a guest. Those conclusions require externally evaluated evidence with an appropriate acquisition and trust boundary. The optional receipt adapter uses `/usr/bin/openssl` only when explicitly configured.

JSON consumer sequence numbers describe records emitted after collection and can help an external collector identify transport gaps. They do not prove that the kernel emitted every relevant event. Local boot identity and heartbeats are observations from the inspected host. Signed witness continuity evidence remains a separate verification scope.

Top-level `metadata_scope` identifies whether kernel/architecture metadata describes the analysis host, an offline acquisition, or an external statement. Per-detector provenance controls the interpretation of individual results. An external-only evidence run avoids loading the analysis host's process/module symbol context.
