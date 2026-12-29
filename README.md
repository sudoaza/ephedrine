# Ephedrine

Ephedrine is a Linux rootkit detection framework written in C11 and eBPF. The default executable statically links its native quote and HTTPS support and embeds its BPF sensor. Local scans require no libbpf, libyaml, Volatility, Python, or attestation command-line tools. Raw Linux syscalls (`openat`, `getdents64`, `faccessat`, `kill`, `bpf`, `perf_event_open`) reduce ordinary userland `LD_PRELOAD` interposition. Optional evidence modes use explicitly supplied trust inputs.

## Features

- **8 detection engines** collecting indicators associated with techniques `T1`–`T20` (`data/techniques.yaml`):
  - `cross_view`: `/sys/module` vs `/proc/modules` (`cv_proc_sysfs_modules`), `cgroup.procs` vs `/proc` (`cv_proc_cgroup_procs`), libc `readdir()` vs raw `SYS_getdents64` (`cv_libc_vs_syscall_dir`, applicable to the dynamic build).
  - `kernel_integrity`: `/proc/kallsyms` module ownership & rootkit signatures (`ki_kallsyms_modules`), taint/tracefs `enabled_functions`/debugfs `kprobes` (`ki_ftrace_kprobes_taint`), raw `SYS_bpf` program & map inventory (`ki_ebpf_inventory`).
  - `persistence`: `/etc/ld.so.preload`, process `LD_PRELOAD`/`LD_AUDIT`, suspicious `/proc/*/maps` (`pe_ld_preload`), udev/modprobe/modules-load/staged `.ko` (`pe_loader_paths`).
  - `behavioral`: `kthreadd` (PID 2) userland lineage (`bh_kthread_lineage`), `io_uring` fds, auditd rules & `/dev/kmsg` (`bh_audit_iouring_dmesg`), plus a native embedded eBPF tracepoint sensor (`--watch`).
  - `out_of_band`: native `/proc/kcore`, ELF64 vmcore, and LiME memory-dump reader (`src/kmem.c`) checking `sys_call_table` (`oob_syscall_table`), x86 function prologues (`oob_dispatcher_prologues`), and VFS/`seq_ops` tables (`oob_vfs_ops_integrity`).
  - `out_of_band` also includes typed offline task graph and credential consistency checks (`dkom_task_consistency`, `dkom_credential_integrity`, `dkom_module_integrity`), with acquisition-bound process-leader inventory comparison.
  - `platform`: boot security posture, firmware acquisition artifact/reference comparison, and virtualization context with explicit evidence limits.
  - `evidence`: native TPM2 quote verification with an enrolled AK and exact selected-PCR policy (`ev_tpm_quote`), authenticated live Keylime API2.4 agent-state observations (`ev_keylime_live`), and optional pinned-key authentication of external verifier receipts (`ev_signed_receipt`).
  - `file_integrity`: digest-pinned regular-file baselines and executable mapping provenance observations.
- **Single static binary**: the compiled eBPF object (`sensor.bpf.o`) is embedded directly via `.incbin` (`src/bpf/embed_bpf.S`).

## Build

Build prerequisites include GCC with static libc, Clang with the BPF target, Linux UAPI headers, `libbpf-dev` for build-time BPF helper headers, OpenSSL 3 development files, and `pkg-config`. Dynamic builds and test harnesses additionally use the system libcurl development package with HTTPS support and libcurl 7.85 or newer. On Debian and Ubuntu these are provided by `build-essential`, `clang`, `libbpf-dev`, `libssl-dev`, `libcurl4-openssl-dev`, and `pkg-config`. The executable has no libbpf runtime dependency. Debian and Ubuntu builds use the compiler multiarch include directory for Linux types. `BPF_CPPFLAGS` can supply additional include paths.

The static target requires the pinned HTTP/TLS-only libcurl built by `scripts/build-static-curl.sh`. The script downloads curl 8.24.0 over HTTPS, verifies the pinned archive SHA-256, and installs the static library under `.deps/curl`. Building it requires the `curl` command, `tar`, XZ support, `sha256sum`, Make, and the OpenSSL development files. The dependency is built explicitly before `make`.

```bash
scripts/build-static-curl.sh
make            # static binary -> build/ephedrine
make dynamic    # dynamic binary -> build/dynamic/ephedrine
make test       # unprivileged tests with Python 3 and the OpenSSL CLI
```

A custom prefix can be supplied to the dependency script and then to Make through `STATIC_CURL_PREFIX`. The dynamic target and test harnesses use the installed OpenSSL/libcurl development packages through `pkg-config`. Native TPM verification calls OpenSSL EVP in-process. Live Keylime requests call libcurl in-process. The optional legacy signed-receipt adapter still invokes `/usr/bin/openssl` when configured.

Static linkage does not embed enrollment keys, PCR policy files, trust bundles, acquired evidence, or network configuration. Live hostname resolution can use `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, and platform NSS components depending on the C library. Keylime uses an explicitly supplied verifier CA and optional client credentials. No Keylime connection is made during an unconfigured default scan. Packaging a static binary also requires attention to the licenses of the linked dependencies. The curl build script installs its `COPYING` under the prefix's `share/licenses/libcurl` directory. Retain the applicable OpenSSL and C-library notices and review their redistribution terms for the dependency versions being distributed.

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

Native TPM verification accepts already captured evidence and an explicitly enrolled key and PCR policy.

```bash
./build/ephedrine --json -d ev_tpm_quote \
  --tpm-quote quote.msg --tpm-signature quote.sig --tpm-ak enrolled-ak.pem \
  --tpm-pcrs observed-pcrs.tsv --tpm-policy enrolled-policy.tsv \
  --tpm-nonce "$CURRENT_TPM_CHALLENGE"
```

All six inputs are required. The C verifier checks the AK signature, exact qualifying-data challenge, selected SHA256 PCR composite, and exact enrollment policy without launching quote tools or a verifier subprocess. The accepted formats and trust assumptions are documented in [native TPM2 verification](docs/tpm.md). An unconfigured native quote detector is skipped during an ordinary scan.

Live Keylime integration uses an existing verifier and enrolled agent.

```bash
./build/ephedrine --json -d ev_keylime_live \
  --keylime-url https://verifier.example:8881 --keylime-agent "$ENROLLED_AGENT_ID" \
  --keylime-ca verifier-ca.pem --keylime-policy-digest "$APPROVED_TPM_POLICY_SHA256" \
  --keylime-max-age 300
```

The [Keylime adapter](docs/keylime.md) deliberately supports the API2.4 single-agent pull-mode contract. It authenticates the HTTPS endpoint, checks the currently exposed TPM-policy fingerprint, and requires a recent historical successful-attestation timestamp and count for a healthy polling result. That status response does not bind the historical success to a policy-version history. The GET request does not issue a new quote challenge or repeat the verifier's evidence evaluation. Separate IMA and measured-boot policies remain outside this adapter's policy pinning. Client certificates can be configured as a pair for deployments using mutual TLS.

Exit code `0` means the selected checks completed without HIGH or CRITICAL findings. Code `1` indicates a CLI error or incomplete checks, code `2` indicates completed checks with alerts, and code `3` indicates alerts alongside incomplete checks. JSON reports expose `complete`, `exit_code`, and `source`. DEGRADED and ERROR results make a scan incomplete. SKIPPED marks an intentionally inapplicable diagnostic or optional evidence mode with no configured inputs. The libc comparison is skipped in the static build.

Offline dumps require their saved kallsyms file and automatically select the memory and DKOM detectors. `--profile core` selects the original three memory checks. They never scan the analysis host's modules, processes, or persistence paths. Saved kallsyms without a dump also limits selection to memory detectors. Report metadata identifies offline acquisition rather than the analysis host's kernel. Supply symbols, raw BTF, and vmlinux from the same kernel and acquisition.

VFS checks resolve actual BTF variable types and read only direct function-pointer members within those objects. Live scans use `/sys/kernel/btf/vmlinux` by default. Offline scans require `--btf` for these checks. Missing variable types or unavailable callback reads produce DEGRADED status. Guessed object layouts are never used. The memory integrity checks currently support little-endian x86-64. LiME kernel-text translation can use a resolvable text mapping. `--page-table-root` additionally enables bounded x86-64 four-level physical page-table translation, including 4 KiB, 2 MiB, and 1 GiB mappings. Five-level paging and encrypted guest memory are unsupported. See [offline object checks](docs/dkom.md) for supported BTF layouts and inventory scope.

An optional vmlinux byte comparison reports completion counts and preserves differences as MEDIUM review findings. Kernel alternatives, ftrace, and livepatches legitimately modify runtime text. Verify build identity and authorized patch state before attributing a difference to malware. Live `/proc/kcore` is supplied by the kernel being examined. Acquisition provenance determines the trust boundary.

Watch mode emits consumer sequence numbers, a local boot identity when readable, periodic `SENSOR_HEARTBEAT` records, and JSON Lines with bounded, escaped process names and labels syscall-entry observations as attempts. It attaches every sensor tracepoint to online CPUs, rejects partial attachment, accounts for ring-buffer reservation losses, and emits a final `SENSOR_SUMMARY`. Watch exit code `0` means monitoring completed with no reported loss or pending data. It does not summarize event severities into scan alert codes. CPU hotplug during monitoring makes the sensor result incomplete and requires a sensor restart. Audit rule-file checks describe configuration presence and do not establish active kernel audit policy.

## Validation Lab (QEMU/KVM)

The lab under `lab/` boots a disposable KVM guest with benign fixtures for selected mechanisms in the corpus. Both clean and planted scans use identical verbosity. The host validator parses complete JSON reports, verifies the detector set and completion status, matches detector, technique, severity, and fixture artifact together, and checks watch readiness and loss accounting. Scanner errors, malformed or truncated output, incomplete memory checks, and failed assertions fail `make lab`. These mechanism fixtures do not establish coverage of every variant in `data/rootkits.yaml`.

**Never load lab fixtures or plant artifacts on your host.** They run only inside the guest VM.

### Prerequisites

- `qemu-system-x86_64` with `/dev/kvm`, `mkfs.ext4` (`e2fsprogs`)
- Kernel headers matching the guest kernel (`LAB_KVER`) and a matching `vmlinuz` at `LAB_KERNEL`
- Python 3 on the host for `lab/validate.py`, with no guest Python requirement
- Guest kallsyms addresses, `/proc/kcore`, tracing/debugfs, and kernel BTF variable types readable for the asserted checks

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

The regression suite uses synthetic memory images, BTF, isolated filesystem trees, ephemeral signature keys, and mocked watch syscalls. It never loads a kernel module, attaches BPF, or plants host persistence. Native quote tests cover established RSA and EC verification with synthetic TPM wire records. The additional interoperability suite uses `swtpm` and `tpm2-tools` to create an AK and quote inside an owned software TPM bound to loopback TCP. Every TPM tool command explicitly targets that instance. It never falls back to a host TPM or `/dev/tpm`.

```bash
EPH_REQUIRE_SWTPM=1 python3 -m unittest discover -s tests -p test_tpm_swtpm.py -v
```

Missing emulator tools cause an explicit skip in an ordinary local test run. `EPH_REQUIRE_SWTPM=1` makes their absence fail, and CI installs both packages and requires these tests. The suite checks actual TPM2 quote/signature wire interoperability and rejection of changed challenges, PCR values, and policy. Keylime tests use a loopback HTTPS/mTLS schema fixture with temporary certificates. These tests have not exercised a physical TPM, production AK enrollment, a real Keylime deployment, or production measured-boot policy. Test-only sensor placeholders are linked only into the harnesses. Production builds always embed the compiled sensor. CI builds static and dynamic executables and checks the production binary against the interoperability and HTTPS fixtures. The privileged guest lab is a separate validation step.

Additional evidence and integrity checks are documented in [platform evidence](docs/platform.md), [native TPM2 verification](docs/tpm.md), [live Keylime state](docs/keylime.md), [signed verifier receipts](docs/evidence.md), and [file integrity](docs/file-integrity.md). Each detector result includes `source`, `verification`, `coverage`, and `observed_at`. Acquisition labels and caller-provided metadata are recorded as assertions. A completed check supports only its stated scope. SKIPPED checks remain visible and do not establish that the corresponding threat class was assessed.

The `all` profile is the default. The `core` profile preserves the original 13-detector scope for the existing disposable mechanism lab. DKOM, platform, evidence, and file checks have separate regression fixtures. The platform collector's posture observations, the native quote verifier, the live verifier-state adapter, and the receipt importer retain distinct coverage scopes. Native quote verification establishes the supplied enrolled-key signature, challenge binding, and selected-PCR policy result. AK hardware provenance, EK certification, challenge lifecycle, event-log replay, and the health of unmeasured runtime or firmware components require appropriate enrollment and acquisition processes. The platform collector performs no arbitrary installed SPI-flash readback or host attestation from inside a guest. A signed receipt or a Keylime status result supports the scope its trusted source actually evaluated.

JSON consumer sequence numbers describe records emitted after collection and can help an external collector identify transport gaps. They do not prove that the kernel emitted every relevant event. Local boot identity and heartbeats are observations from the inspected host. Signed witness continuity evidence remains a separate verification scope.

Top-level `metadata_scope` identifies whether kernel/architecture metadata describes the analysis host, an offline acquisition, a native quote verification, a live verifier observation, or an external statement. Combined evidence modes use `multiple_evidence_sources`, and an explicit evidence engine with no inputs uses `unconfigured_evidence`. Per-detector provenance controls the interpretation of individual results. An evidence-only run avoids loading the analysis host's process/module symbol context.
