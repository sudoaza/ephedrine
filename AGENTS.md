# AGENTS.md

Guidance for coding agents working in the Ephedrine repository.

## Project Overview

Ephedrine is a C11 + eBPF Linux rootkit detection framework compiled into a single static binary (`build/ephedrine`). Native TPM quote verification uses OpenSSL 3 EVP in-process, and the live Keylime adapter uses libcurl in-process. Both libraries are statically linked in the default target. Local scans require no libbpf or Python runtime. Optional signed external receipts invoke `/usr/bin/openssl`. Evidence modes require supplied trust inputs, and HTTPS hostname resolution can depend on platform DNS/NSS files and components.

## Architecture & Layout

- `include/ephedrine.h` — core types (`eph_ctx_t`, `eph_report_t`, `eph_detector_t`, `eph_kallsyms_t`), raw syscall helpers, `eph_fmt()`.
- `include/eph_events.h` — ABI shared between `src/bpf/sensor.bpf.c` and userspace (`struct eph_bpf_event`).
- `src/main.c` — CLI entry point only (argument parsing, orchestration, exit codes `0`/`1`/`2`/`3`).
- `src/core.c` — raw syscall I/O (`openat`, `getdents64`, `faccessat`, `kill`), `eph_strset_t`, built-in technique table `g_techniques[]`, `eph_ctx_init()` (loads `/proc/modules` and `/proc/kallsyms` once), detector orchestration, text/JSON report output.
- `src/btf.c` — bounded raw BTF type, member, variable, and callback layout reader.
- `src/hash.c` — SHA-256 integrity comparisons and regular-file hashing.
- `include/eph_tpm.h`, `src/tpm.c`, and `src/detectors/tpm.c` — bounded TPM2 quote/PCR/policy parsing and native enrolled-key verification.
- `include/eph_keylime.h`, `src/keylime_json.c`, and `src/detectors/keylime.c` — bounded response parsing and live HTTPS Keylime API2.4 pull-mode state observation.
- `scripts/build-static-curl.sh` — source-pinned static HTTP/TLS transport dependency build.
- `include/eph_dkom.h` — typed object-reading API.
- `src/kmem.c` — native `/proc/kcore`, ELF64 vmcore, and LiME (`EMiL`) memory reader + unstripped `vmlinux` symtab lookup.
- `src/detectors/` — 8 engines, including these modules:
  - `cross_view.c`
  - `kernel_integrity.c`
  - `persistence.c`
  - `behavioral.c` (includes native zero-libbpf eBPF loader & ringbuf consumer for `--watch`)
  - `out_of_band.c` and `dkom.c`
  - `platform.c`
  - `evidence.c`, `tpm.c`, and `keylime.c`
  - `file_integrity.c`
- `src/bpf/sensor.bpf.c` & `src/bpf/embed_bpf.S` — tracepoint eBPF sensor embedded into the binary via `.incbin`.
- `data/techniques.yaml` & `data/rootkits.yaml` — reference taxonomy and rootkit corpus (not parsed at runtime).
- `lab/` — disposable QEMU/KVM validation lab (`testmod/eph_testhide.c`, `build_rootfs.sh`, `init.sh`).

## Coding & Design Rules

- **Strict build**: `make` compiles with `-std=gnu11 -O2 -g -Wall -Wextra -Werror -static`. Keep zero warnings.
- **Default static linkage**: keep `libbpf`, `libyaml`, Volatility, and dynamic-library requirements out of the default `all` target. Native TLS/quote dependencies are linked statically. Keep trust inputs explicit and distinguish default local scans from configured network and external-receipt modes.
- **Native evidence scope**: use established OpenSSL EVP operations for quote verification and libcurl for HTTPS. Preserve enrolled-key, challenge, exact PCR selection, and policy bindings. Keylime status is current verifier state with historical success metadata, without a new quote challenge or an attestation-policy history guarantee. Physical TPM enrollment and real verifier validation remain separate operational steps.
- **Raw syscalls for sensitive reads**: use `eph_raw_read_file`, `eph_raw_list_dir`, `eph_raw_path_exists`, `eph_raw_kill` in detectors rather than `fopen`/`opendir` (except where `cv_libc_vs_syscall_dir` intentionally compares libc `readdir()` against raw `getdents64`).
- **Read lookups once**: shared state (`/proc/modules`, `/proc/kallsyms`) is loaded once in `eph_ctx_init()` and passed via `const eph_ctx_t *ctx`. Do not re-parse them inside detectors.
- **Tight exemptions**: any false-positive exemption (e.g., `is_kernel_pseudo_module_sym` in `kernel_integrity.c`, `is_known_benign_preload` in `persistence.c`) must verify concrete system invariants (such as `/sys/module/<name>` absence or full install prefix) rather than trusting basenames alone.
- **Keep `main.c` thin**: reusable logic belongs in `core.c`, `kmem.c`, or `src/detectors/`.

Build the static transport first with `scripts/build-static-curl.sh`, then run `make`. The native dependency build requires OpenSSL 3 development files (`libssl-dev`), `pkg-config`, a C toolchain, and the download/extraction tools described in README. `make dynamic` and test harnesses also use the system libcurl development package. `make` and `make dynamic` build the real embedded BPF sensor.

Run `make test` for unprivileged regression coverage. Tests use Python 3, OpenSSL, and the native development libraries. Install `swtpm` and `tpm2-tools` and set `EPH_REQUIRE_SWTPM=1` when requiring actual software-TPM interoperability. Every TPM command must target the test's owned loopback instance through explicit TCTI configuration. Never use a host TPM or `/dev/tpm` for regression tests. The legacy guest mechanism lab explicitly uses `--profile core`. See `docs/tpm.md` and `docs/keylime.md` for the supported contracts and assurance limits.

## Validation Lab Rules

- **Guest-only**: never `insmod` lab modules or write `/etc/ld.so.preload`, `/etc/udev/rules.d/99-eph.rules`, or `/etc/modprobe.d/eph.conf` on the host.
- **Benign fixtures only**: lab fixtures reproduce detection-relevant mechanisms (list-hide, no-op ftrace/kprobe, unnamed no-op BPF prog, `io_uring_setup`, `LD_PRELOAD`) with no malicious payload.
- **Run & verify**: `make lab LAB_KVER=<ver>` builds `ephedrine`, `eph_testhide.ko`, and `lab/rootfs.ext4`, boots QEMU/KVM, and prints `VERIFY`/`ASSERT`/`SUMMARY`. All assertions must pass (`fail=0`) and clean baseline must report `0` findings.
