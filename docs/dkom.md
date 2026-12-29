Offline DKOM checks

Ephedrine can inspect supported kernel object relationships in a coherent offline memory acquisition. Its DKOM findings describe structural inconsistencies and process-inventory disagreements. They do not establish that a snapshot is trustworthy or that a credential change was unauthorized.

The three detector IDs are `dkom_task_consistency`, `dkom_credential_integrity`, and `dkom_module_integrity`. Default live scans mark these offline checks SKIPPED. Explicitly requesting one without its prerequisites produces DEGRADED status.

```bash
./build/ephedrine --json --memdump guest.vmcore --kallsyms guest.kallsyms \
  --btf guest.btf --acquisition-id capture-123 \
  --task-inventory guest.tasks -d dkom_task_consistency

./build/ephedrine --json --memdump guest.lime --kallsyms guest.kallsyms \
  --btf guest.btf --page-table-root 0x12345000 \
  -d dkom_credential_integrity

./build/ephedrine --json --memdump guest.vmcore --kallsyms guest.kallsyms \
  --btf guest.btf -d dkom_module_integrity
```

Supply the kernel's raw BTF file and saved symbols from the kernel represented by the acquisition. Analyzing a guest image never uses the analysis host's live process or module inventory.

The task and credential checks use the following approach.

The task detector starts at the saved `init_task` address. It uses BTF-defined members to validate the circular process list, reciprocal list links, task identity against its referenced PID object, process start time, and active PID namespace. It rejects duplicate initial-namespace PIDs and stops on unavailable mappings, unsupported layouts, unexpected cycles, or the traversal limit. Typed reads are bounded and support fields crossing memory segments or pages.

The supported census covers the kernel's process-leader list. It does not enumerate every thread or search allocator/slab residue for disconnected objects. The optional inventory supplies additional candidate object addresses from a separate collector. A candidate is read and its PID, TGID, start time, active PID namespace, and exit state are checked before a missing-list observation is corroborated. The detector also observes live process leaders present in the image but absent from the supplied inventory.

The credential detector reads both `cred` and `real_cred` on non-exiting listed tasks. It checks accessible typed credential fields and user-namespace inode references, nonzero usage, and invalid UID/GID sentinel values. UID or GID zero, shared credential objects, and distinct `cred`/`real_cred` pointers are legitimate. The detector does not infer malicious privilege escalation from those conditions. Refcount saturation is not mistaken for zero usage. Structural inconsistencies can also arise from torn captures or mismatched kernel metadata.

The inventory uses the following format.

The inventory is a UTF-8/ASCII, LF-delimited text file with no embedded NUL bytes. The exact version line, acquisition identifier, scope, source label, and at least one process row are required. Duplicate PIDs, malformed values, unsupported thread rows, and mismatched acquisition IDs prevent comparison.

```text
EPH_TASK_INVENTORY_V1
acquisition_id=capture-123
scope=process_leaders
source=external_snapshot
process 101 101 123456789000 4026531836 ffff888012345000
process 205 205 987654321000 4026532000 ffff888067890000
```

Each process row gives the decimal PID, decimal TGID, decimal `task_struct.start_boottime` in nanoseconds, decimal active PID namespace inode, and hexadecimal task virtual address. PID and TGID are the kernel's initial-namespace numbers from the task object. They remain initial-namespace numbers even when the row identifies a nested active PID namespace. They must be equal for this process-leader scope. A PID shown inside a container's own namespace is insufficient by itself.

The source label accepts `external_snapshot` or `host_observation`. Both are caller assertions. Matching acquisition identifiers provide association and protect against accidental mixing. They are not authentication, proof of simultaneous collection, or a TPM attestation. Disagreement with a supplied inventory is reported as an INFO or MEDIUM observation, with unverified provenance. A wrong or stale PID start time does not produce a rootkit verdict. Exiting tasks and unavailable object reads reduce comparison confidence or coverage.

Module checking uses these typed relationships.

The module detector resolves the `modules` list head, the BTF-defined module `list` and `name` members, reciprocal links, and name termination within the actual typed array. An empty module list can have a valid root. The check does not discover arbitrary disconnected module objects or establish module authorization. It does not infer absence of all hidden modules from a consistent list.

Memory translation and supported layouts have the following limits.

ELF64 acquisitions use their captured virtual-address mappings. Reads can cross adjacent mapped segments. An explicitly supplied page-table root can also resolve addresses through captured physical mappings where available.

LiME captures contain physical memory. The existing kernel-text translation heuristic remains available for supported text mappings. General task and credential objects require a valid physical page-table root supplied with `--page-table-root`. This value is an aligned physical PML4 address from the captured x86-64 kernel address space, without CR3 flags or PCID bits. The reader implements four-level translation, including 4 KiB, 2 MiB, and 1 GiB mappings, checks 48-bit canonical virtual addresses, present entries, and reserved huge-page address bits, and bounds every physical read to captured segments. Ambiguous overlapping physical mappings are rejected. Invalid entries and unavailable mappings produce incomplete results. Correct root association remains the caller’s responsibility. The option does not obtain a root from the running analysis host.

Only little-endian x86-64 objects with supported BTF member names and sizes are implemented. The task layout requires `tasks`, `pid`, `tgid`, `start_boottime`, `exit_state`, `cred`, `real_cred`, and `thread_pid`. Active namespace resolution follows the typed PID `level` and variable-tail `numbers` array. The implementation supports the zero-length/flexible and historical one-element array declarations with a bounded namespace level of at most 32. Credential usage currently requires a typed `usage.counter` field of 32 or 64 bits. Required fields represented as bitfields, anonymous paths, or unsupported layouts are explicitly unavailable. Structure members and nested named paths are resolved through modifiers and typedefs rather than hardcoded offsets.

The reader does not support x86 five-level paging, encrypted guest memory, a general guest-physical-to-host translation layer, architectural memory-encryption address bits, or ARM page tables. Captures relying on these facilities need an appropriate external acquisition/translation path. Snapshot provenance, kernel build identity, and capture coherence must be verified outside these object checks. Results include the supplied source and unverified acquisition status.

The test suite uses constructed ELF/LiME images, page tables, BTF, and benign object graphs. It covers coherent and inconsistent relationships, nested PID namespaces, identity mismatch, PID reuse, legitimate root/shared/overridden credentials, zero usage, bounded names, unreadable memory, and cross-page reads. No test loads a kernel module or modifies the host's kernel objects.
