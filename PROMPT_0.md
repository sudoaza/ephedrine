# Phase 1 — Rootkit technique enumeration for Ephedrine

## 0. Scope note: “Ephedrine”

I could not locate a public repository for an open-source rootkit-detection kit called **Ephedrine**; searches are dominated by the pharmaceutical compound. I will therefore treat **Ephedrine as your internal project/codename** and define Phase 1 as the technique inventory and detection-coverage baseline. If a public Ephedrine repo exists, send the URL and I can map its current detectors against this taxonomy.

One important framing: **“detect all known techniques” cannot mean “guaranteed detection from inside a compromised kernel.”** A ring-0 rootkit can hook the detector’s own syscalls, hide from `/proc`, hide from ftrace/kprobes, or subvert eBPF tooling. Ephedrine should therefore be designed as a **multi-view, layered detector**: cross-view checks, kernel-integrity checks, behavioral telemetry, persistence checks, and out-of-band/memory forensics. The goal is **coverage of known technique classes plus independent verification**, not a single in-guest oracle.

---

## 1. Diamorphine: techniques and detection

### 1.1 What Diamorphine does

Diamorphine is a compact LKM rootkit for Linux 2.6.x–7.x, x86/x86_64 and ARM/ARM64. Its advertised features are:

- module starts invisible;
- hide/unhide a process with signal **31**;
- toggle module visibility with signal **63**;
- make a user root with signal **64**;
- hide files/directories beginning with `MAGIC_PREFIX`.

The source shows the actual mechanisms.

| Technique | Diamorphine implementation | Detection implication |
|---|---|---|
| **LKM self-hiding** | `module_hide()` calls `list_del(&THIS_MODULE->list)`, removing the module from the kernel module list; it also clears `sect_attrs` via `tidy()`. | `/proc/modules` and `lsmod` omit it, but a separate sysfs entry may remain. Cross-view `/proc/modules` vs `/sys/module/` is a strong signal. |
| **Syscall-table / dispatcher hooking** | Resolves `sys_call_table` through `kallsyms_lookup_name`, or brute-force scanning on old kernels; hooks `getdents`, `getdents64`, and `kill`. On newer x86 kernels that dispatch through `x64_sys_call`/`ia32_sys_call`, it patches the indirect call site rather than the table directly using its “FlipSwitch” logic. | Compare `sys_call_table` entries with expected addresses from `vmlinux`/`System.map`; inspect the `x64_sys_call` dispatcher call targets; function-pointer integrity checks are needed on kernels ≥6.9 where table hooking alone may not be used. |
| **Kprobe-assisted symbol resolution** | Recent Diamorphine uses a temporary kprobe to obtain `kallsyms_lookup_name` when the symbol is not exported, then unregisters the probe. | The kprobe is transient, so a live kprobe list may miss it. Audit kprobe registration/`dmesg`; do not rely solely on `/sys/kernel/debug/kprobes/list`. |
| **Write-protect bypass** | On x86, disables CR0 write protection; on ARM/ARM64, uses `update_mapping_prot` or a writable vmalloc alias to patch the syscall table. | Kernel text/rodata integrity deviation; Secure Boot, lockdown, and W^X make this harder but do not replace detection. |
| **File/directory hiding** | `hacked_getdents64` copies the directory buffer into kernel memory, walks `linux_dirent64` entries, and removes entries whose name starts with `MAGIC_PREFIX` (`diamorphine_secret`). | `ls`/`find` will not show them, but direct path access by known name may still work. Offline filesystem analysis or raw directory parsing reveals them. |
| **Process hiding** | In `/proc`, the same getdents hook removes numeric PID entries whose task has `PF_INVISIBLE` set. | `/proc` listing and `ps` may both be filtered. Use an independent view such as `cgroup.procs`, PID brute-force with `kill(pid,0)`, kernel-module enumeration, or memory forensics. |
| **Signal-based control channel** | Hooks `kill`: signal **31** toggles `PF_INVISIBLE`; signal **63** toggles module visibility; signal **64** calls `give_root()` and commits new credentials with UID/GID 0. | Audit `kill` syscalls with signals 31, 63, and 64; Elastic has a rule for unusual kill signals in the 32–64 range. |
| **Privilege escalation** | `give_root()` prepares new `cred` structures and sets UID/GID/eUID/etc. to 0, then `commit_creds()`. | Correlate `kill` signal 64 with subsequent credential changes or a process becoming UID 0. |

Diamorphine does **not** advertise network hiding or built-in persistence; it is primarily a concealment and privilege-escalation rootkit.

### 1.2 Concrete Diamorphine detection checks

1. **Module cross-view**  
   Compare:
   ```bash
   cat /proc/modules | awk '{print $1}' | sort > /tmp/procmods
   ls /sys/module/ | sort > /tmp/sysmods
   comm -13 /tmp/procmods /tmp/sysmods
   ```
   A module present in `/sys/module/` but absent from `/proc/modules` is hidden from the module list. This is the simplest Diamorphine detection and is documented by Google Cloud’s Diamorphine inspection example.  
   **Caveat:** KoviD also hides from sysfs, so this check is Diamorphine-specific, not universal.

2. **Kallsyms/symbol residue**  
   Diamorphine’s `list_del` self-hiding removes the module from the module list but does not necessarily remove its symbols from `/proc/kallsyms`. Search for module-specific symbols:
   ```bash
   grep -E 'diamorphine|hacked_getdents|hacked_kill|module_hide' /proc/kallsyms
   ```
   The MalwareIntel analysis explicitly recommends checking `/proc/kallsyms` for Diamorphine symbols and auditing kill signals 31/63/64.

3. **Syscall-table and dispatcher integrity**  
   Compare syscall-table entries against expected addresses derived from `System.map`/`vmlinux` for the running kernel. If a syscall entry points into a module or an unexpected address, it is suspicious. On newer x86 kernels, inspect the `x64_sys_call` dispatcher’s indirect call targets rather than relying only on `sys_call_table`.  
   For live detection, a trusted kernel module or out-of-band memory analysis is more reliable than a userland tool that may itself be hooked.

4. **Audit control signals**  
   Add auditd rules for `kill` and alert on signals 31, 63, 64, or more generally the unusual 32–64 range:
   ```bash
   -a always,exit -F arch=b64 -S kill -k rootkit_kill_signal
   ```
   Correlate signal 64 with credential changes and signal 31 with processes disappearing from `/proc`.

5. **Independent process view**  
   Do not compare only `/proc` vs `ps`, because both can be filtered by getdents hooks. Use an independent kernel view such as:
   - `cat /sys/fs/cgroup/<path>/cgroup.procs`;
   - a trusted kernel module that walks `for_each_process()`;
   - memory forensics with Volatility `linux.hidden_modules` / `linux.check_syscall`;
   - PID brute-force with `kill(pid, 0)` for small PID ranges.

6. **File hiding checks**  
   - If the prefix is known, `stat` the suspected path directly; direct lookup may still resolve even when directory enumeration is filtered.
   - Check directory `nlink` consistency: hidden subdirectories can make link counts inconsistent.
   - Analyze the filesystem offline with `debugfs`, `fls`, or a raw image.
   - Search the module binary/disk for `diamorphine_secret`, `hacked_getdents64`, `hacked_kill`, and the signal constants.

7. **Memory forensics**  
   Capture memory with LiME and analyze with Volatility 3:
   ```bash
   vol3 -f memory.lime linux.hidden_modules
   vol3 -f memory.lime linux.check_syscall
   ```
   This is slower but far harder for an in-guest rootkit to subvert than live `/proc` checks.

8. **Module load artifacts**  
   Check `dmesg` for module-load messages, signature/taint warnings, or kprobe warnings. Diamorphine may not log loudly, but module loading often leaves kernel log or taint evidence. A kernel with `CONFIG_MODULE_SIG_FORCE` or lockdown would block unsigned Diamorphine outright.

---

## 2. Other open-source rootkits and technique families

The public Linux rootkit ecosystem spans several distinct hooking and evasion classes. The Virus Bulletin 2025 taxonomy is useful for organizing them: IDT hooking is obsolete; syscall-table hooking is largely obsolete on 6.9+ but still appears in hybrids; inline hooking is mitigated by lockdown/W^X but still used; VFS hooking, ftrace hooking, kprobe hooking, and eBPF hooking are viable; io_uring is an evasion rather than a hooking mechanism.

### 2.1 Representative rootkits

| Rootkit / family | Class | Techniques | What to detect |
|---|---|---|---|
| **Diamorphine** | LKM, syscall/dispatcher hooking | Module-list self-hiding; hooks `getdents`/`getdents64` and `kill`; signal-based process/file/module hiding and root escalation; kprobe for symbol lookup; CR0/vmap write-protect bypass. | `/proc/modules` vs `/sys/module`; kallsyms symbols; syscall/dispatcher integrity; audit kill 31/63/64; independent process view; memory forensics. |
| **Reptile** | LKM, KHOOK inline hooking + VFS/network hooks | KHOOK framework performs inline function patching; hides files, processes, self, TCP/UDP connections; provides root, persistence, file-content tampering, port-knocking backdoor, TTY shell; uses hooks such as `sys_kill`, `vfs_read`, `tcp4_seq_show`; port knocking hooks `ip_rcv()`. | Function-prologue integrity versus `vmlinux` (KHOOK writes jumps into kernel text); ftrace/kprobe state; hidden module/process cross-view; external packet capture for magic packets/port knocking; udev persistence rule; disk artifacts under `/reptile` and `/lib/udev/reptile`. |
| **KoviD** | LKM, ftrace hooking | Hides itself from **both** `/proc/modules` and `/sys/module`; hijacks `filldir`/`filldir64` via ftrace for file/directory hiding; ftrace syscall/function hijacking; process hiding; log tampering; TCP/UDP hiding; CPU-usage hiding; backdoors via port knocking/magic packets; root via `kill -SIGCONT 666`; persistence via Volundr; BPF anti-rootkit evasion. | Sysfs-vs-proc diff is insufficient. Use ftrace-ops integrity checks, module-memory scanning, kallsyms/symbol residue, BPF-based hook detection, out-of-band memory forensics, and persistence-file monitoring. KoviD explicitly claims evasion of some BPF anti-rootkit tools. |
| **Suterusu / Adore-NG** | LKM, VFS hooking | Instead of modifying `sys_call_table`, hooks VFS `file_operations` such as `readdir`/`iterate_shared` for procfs and root filesystem; hides files, processes, network entries; manipulates module lists; basic backdoor. | Check VFS function pointers (`proc_root_operations`, `proc_pid_operations`, filesystem `file_operations`) for pointers into module memory or unexpected addresses; memory forensics; compare directory views with independent filesystem metadata. |
| **PUMAKIT** | LKM, hybrid ftrace + syscall table | Uses ftrace to hook 18 syscalls and several kernel functions; also uses direct syscall-table hooks; hides files/directories/processes; disables SELinux; credential/key theft; C2; uses `rmdir()` as a control/privesc channel; userland Kitsune shared-object component. | Ftrace hook detection plus syscall-table integrity; audit unusual `rmdir` calls from privileged processes; SELinux status changes; unexpected kernel threads; C2 network behavior; memory forensics. |
| **TripleCross** | eBPF rootkit | eBPF programs attach to syscall entry (`execve`) and XDP/TC hooks; library injection; `LD_PRELOAD` persistence; process hiding/execution manipulation; no LKM. | `bpftool prog list`, `bpftool map list`, `bpftool prog show`; audit `bpf()` syscalls; `bpf_probe_write_user` kernel log; `LD_PRELOAD`/`/etc/ld.so.preload` artifacts; unexpected eBPF attachments. TripleCross does not filter `bpftool prog list`, so programs are partially visible. |
| **Boopkit** | eBPF backdoor/rootkit | eBPF socket-buffer manipulation for a covert C2 channel; magic-packet-activated reverse shell; uses `bpf_probe_write_user`. | Kernel log entries for `bpf_probe_write_user`; BPF program/map inventory; network packet capture for magic packets; suspicious TCP behavior; audit BPF syscalls. |
| **Azazel / JynxKit / Jynx2 / Beurk / Symbiote** | Userland, dynamic-linker hijacking | Uses `LD_PRELOAD` and/or `/etc/ld.so.preload` to load a malicious shared object; interposes libc functions such as `readdir`, `open`, `fopen`, `connect`; hides processes, files, directories, and network connections. | Inspect `/etc/ld.so.preload`, `LD_PRELOAD`/`LD_AUDIT`, `/etc/ld.so.conf*`, and `/proc/<pid>/maps` for unexpected shared objects; verify GOT/PLT and on-disk libraries; use static binaries for some checks; file-integrity monitoring for dynamic-linker configuration. |
| **RingReaper / Curing** | Userland, io_uring evasion | Does not install global hooks; replaces `read`/`write`/`recv`/`send`/`connect` with `io_uring_prep_*` operations to reduce syscall telemetry; backdoor/post-exploitation commands. | Audit `io_uring_setup`, `io_uring_enter`, `io_uring_register`; monitor unusually large `to_submit` batches; seccomp-block `io_uring` if not needed; inspect ring/file-descriptor state; correlate with process behavior. |

Additional public corpus entries worth including in Phase 1 test coverage: **Bedevil, BrokePKG, Modbkit, Snapekit, and Symbiote** appear in the Virus Bulletin rootkit dataset and detection-statistics table. They are useful negative/positive controls for userland, package-manager, and persistence detections.

### 2.2 Technique taxonomy for Ephedrine

Use this as the Phase 1 `techniques.yaml` skeleton:

| ID | Technique class | Examples | Primary telemetry / oracle |
|---|---|---|---|
| T1 | LKM module-list self-hiding | Diamorphine, Reptile, KoviD | `/proc/modules` vs `/sys/module`; module memory; kallsyms; sysfs kobjects |
| T2 | Syscall-table hooking | Diamorphine, older LKMs, PUMAKIT | `sys_call_table` pointer comparison against `vmlinux`/`System.map`; `crash`/Volatility |
| T3 | Dispatcher call-site patching | Diamorphine on x86 dispatcher kernels | `x64_sys_call`/`ia32_sys_call` call-target integrity; kernel text prologue/call inspection |
| T4 | VFS `file_operations` hooking | Suterusu, Adore-NG | `file_operations` pointer integrity for procfs/rootfs; module-memory pointer checks |
| T5 | Inline / KHOOK patching | Reptile | Function-prologue comparison with `vmlinux`; W^X/lockdown status; memory forensics |
| T6 | Ftrace hooking | KoviD, PUMAKIT, Singularity | Active ftrace ops/trampolines; tracefs state; trusted kernel module inspection |
| T7 | Kprobe / jprobe abuse | Symbol-resolution stage in Diamorphine; other LKMs | `/sys/kernel/debug/kprobes/list`; kprobe registration audit; `dmesg`; transient probes |
| T8 | eBPF hooking/backdoor | TripleCross, Boopkit, ebpfkit | `bpftool prog/map list`; `bpf()` audit; `bpf_probe_write_user` log; attachment points |
| T9 | Userland dynamic-linker hijacking | Azazel, Jynx, Beurk, Symbiote | `/etc/ld.so.preload`; `LD_PRELOAD`; `/proc/<pid>/maps`; GOT/PLT; file integrity |
| T10 | io_uring syscall evasion | RingReaper, Curing | Audit `io_uring_*`; batch-size/process correlation; seccomp |
| T11 | Persistence | Reptile udev, KoviD Volundr, Singularity modules-load.d | File-integrity monitoring on `/etc/modules-load.d`, `/etc/modprobe.d`, `/etc/udev/rules.d`, systemd units, cron |
| T12 | Control channels | Diamorphine signals 31/63/64; PUMAKIT `rmdir`; KoviD `/proc` interface | Audit unusual signals, `rmdir`, procfs writes, kernel-thread command execution |
| T13 | Root privilege escalation | Diamorphine signal 64; KoviD `kill -SIGCONT 666`; PUMAKIT `rmdir` | Credential-change telemetry; unusual `kill`/`rmdir`; UID transitions; eBPF `commit_creds` monitoring |

---

## 3. Detection methods mapped to techniques

Ephedrine should not be “one detector.” It should be a set of detectors with different trust levels.

### 3.1 Cross-view detectors

These compare two kernel views that should agree but are maintained by different subsystems.

- **Module view:** `/proc/modules` vs `/sys/module/` — detects Diamorphine-style `list_del` self-hiding, but **not KoviD**, which also hides from sysfs.
- **Process view:** `/proc` numeric entries vs `cgroup.procs`, kernel task iteration, or PID brute force. This bypasses `getdents` filtering because `cgroup.procs` uses a different path.
- **File view:** live directory listing vs offline filesystem metadata/`debugfs`/raw image. A hidden directory entry still exists on disk.
- **Network view:** `/proc/net/*` vs external packet capture or a separate network sensor. A rootkit that hooks `tcp4_seq_show` hides connections from local tools but not from the wire.
- **Symbol view:** `/proc/kallsyms` vs `/sys/module/<name>/sections/.text` vs expected `vmlinux` symbol map.

### 3.2 Kernel-integrity detectors

These need a trusted kernel module, a hypervisor, or memory forensics.

- **Syscall table:** compare every entry with the expected symbol address for the running kernel. For dispatcher-based kernels, inspect `x64_sys_call` call targets.
- **Function prologues:** compare the first bytes of `sys_kill`, `vfs_read`, `tcp4_seq_show`, etc. against the unstripped `vmlinux`. KHOOK/Reptile inline patching will show a jump or modified prologue.
- **VFS function pointers:** compare `file_operations` pointers for procfs and rootfs with expected kernel-text addresses. Suterusu/Adore-NG hook `readdir`/`iterate_shared`.
- **Ftrace state:** inspect registered `ftrace_ops`, filters, and trampolines. KoviD and PUMAKIT register legitimate ftrace callbacks, so the hook is “legitimized” and may appear in tracing infrastructure.
- **Kprobe state:** `/sys/kernel/debug/kprobes/list` and kernel log. Diamorphine’s kprobe is transient, but other rootkits may leave active probes.
- **eBPF state:** `bpftool prog list`, `bpftool map list`, attachment points, and helper usage. TripleCross is partially visible because it does not filter `bpftool prog list`.
- **Kernel text/rodata integrity:** hash or compare critical regions against a known-good kernel; lockdown/Secure Boot/W^X are prevention and raise the bar, but detection still needs an integrity oracle.

### 3.3 Behavioral telemetry

- **Auditd:** module load syscalls (`init_module`, `finit_module`), `kill` with unusual signals, `bpf`, `io_uring_*`, `rmdir` from unusual contexts, writes to module-load and dynamic-linker configuration paths.
- **eBPF-based sensor:** watch `sys_enter_execve`, `sys_enter_io_uring_enter`, `bpf` helper calls, credential changes, and kworker/kthread spawning userland commands. But the sensor itself must be trusted; a rootkit can interfere with eBPF monitoring.
- **Process lineage:** kernel threads (`kworker`, `kthreadd`) spawning shells or userland commands is suspicious; Reptile and PUMAKIT have been observed using kernel threads for userland execution.
- **Network behavior:** magic packets, port-knocking sequences, reverse shells that do not appear in local `/proc/net` views. External packet capture is the independent oracle.

### 3.4 Persistence and at-rest checks

Rootkits must reload after reboot. Monitor:

- `/etc/modules`, `/etc/modprobe.d/*`, `/etc/modules-load.d/*` for LKM persistence;
- `/etc/udev/rules.d/*` for Reptile-style udev triggers;
- systemd units/timers, cron, rc.local, sudoers for loader execution;
- `/etc/ld.so.preload`, `/etc/ld.so.conf*`, shell startup files for userland rootkits;
- module files and `.so` files in unusual locations (`/dev/shm`, `/tmp`, `/var/tmp`).

### 3.5 Out-of-band and memory forensics

This is the highest-trust layer:

- **LiME + Volatility 3:** `linux.hidden_modules`, `linux.check_syscall`, hidden files, kernel object scanning. This is explicitly recommended in the Diamorphine/Reptile/Suterusu analysis.
- **Hypervisor introspection:** inspect guest physical memory from outside the guest, or use a trusted host-side agent. This is the only way to avoid a fully compromised in-guest kernel.
- **Crash dumps / `crash` utility:** inspect syscall table, module list, task list, and function prologues against `vmlinux`.
- **Hardware-assisted verification:** Secure Boot, TPM measurements, IMA appraisal, dm-verity. These are prevention/attestation, not runtime hook detection, but they reduce the attack surface.

---

## 4. Ephedrine Phase 1 plan

### 4.1 Deliverables

1. **`techniques.yaml`** — the T1–T13 taxonomy above, with fields:
   - technique ID, name, class;
   - kernel versions/architectures where viable;
   - hook target(s);
   - artifacts;
   - required telemetry;
   - detector module;
   - evasion variants;
   - false-positive notes.

2. **`rootkits.yaml`** — inventory of test samples:
   - Diamorphine, Reptile, KoviD, Suterusu, Adore-NG, PUMAKIT, TripleCross, Boopkit, Azazel, RingReaper, plus corpus entries Bedevil/BrokePKG/Modbkit/Snapekit/Symbiote.
   - For each: source URL, build instructions, supported kernels, expected techniques, ground-truth artifacts.

3. **Dirty-VM lab harness:**
   - QEMU/KVM snapshots for clean baseline and each rootkit;
   - automated load/unload scripts;
   - memory capture via LiME or hypervisor dump;
   - ground truth from `crash`/Volatility;
   - network capture outside the guest for network-hiding rootkits.

4. **Detector plugin interface:**
   - `cross_view`: proc/sysfs, proc/cgroup, live/offline filesystem, local/external network;
   - `kernel_integrity`: syscall table, dispatcher calls, function prologues, VFS ops, ftrace ops, kprobes;
   - `behavioral`: auditd/eBPF rules for kill signals, bpf, io_uring, module load, rmdir;
   - `persistence`: file-integrity checks on loader paths;
   - `out_of_band`: memory forensics/hypervisor.

5. **Coverage matrix** — rootkit × technique × detector × detected/not-detected × false positives × kernel version.

### 4.2 Suggested architecture

```
Ephedrine orchestrator
├── cross-view engine
│   ├── proc-vs-sysfs module check
│   ├── proc-vs-cgroup process check
│   ├── live-vs-offline filesystem check
│   └── local-vs-external network check
├── kernel-integrity engine
│   ├── syscall table / dispatcher integrity
│   ├── function-prologue integrity
│   ├── VFS file_operations integrity
│   ├── ftrace/kprobe state
│   └── eBPF program/map inventory
├── behavioral engine
│   ├── auditd rules
│   ├── bpf/io_uring telemetry
│   └── process-lineage anomalies
├── persistence engine
│   └── module-load, udev, systemd, ld.so.preload FIM
└── out-of-band engine
    ├── LiME/Volatility
    └── hypervisor memory introspection
```

### 4.3 Acceptance criteria for Phase 1

- Every rootkit in the corpus is detected by **at least one independent detector**, and ideally by two from different classes.
- Every detector is tested against a clean baseline and against benign kernel modules/BPF programs; false-positive rate is recorded.
- Evasion variants are explicitly tested:
  - Diamorphine with sysfs still visible vs KoviD with sysfs hidden;
  - Reptile inline hooks vs ftrace hooks;
  - eBPF rootkit with and without `bpftool` filtering;
  - userland rootkit with static binaries as a negative control;
  - io_uring agent with `io_uring` disabled by seccomp.
- The coverage matrix documents **known blind spots**, especially same-kernel detection limitations.

### 4.4 Realistic scope statement

A rootkit that fully controls ring 0 can defeat any detector running in the same kernel if it is specifically designed to do so. Ephedrine should therefore define success as:

> **Detect known technique classes with independent views, and escalate to out-of-band verification when in-guest evidence is inconsistent or incomplete.**

That is a defensible Phase 1 goal. “Detect all known techniques” should mean **coverage of the taxonomy plus validated detectors**, not a guarantee against an adaptive kernel adversary.