File and executable mapping evidence

`fi_file_baseline` compares regular files with a manifest whose exact bytes are pinned by the operator's separately supplied SHA-256 digest. The manifest is not learned from the currently inspected host. Distribute the manifest and expected digest through a trusted administrative channel. The digest binds the selected manifest bytes, with no implied vendor signature or automatic approval of software changes.

The format starts with `EPH-BASELINE`, one literal tab, `1`, and a line feed. Each remaining line contains a 64-character hexadecimal SHA-256 digest, one tab, an absolute logical pathname, and a line feed. Blank lines, duplicate paths, NULs, control characters, dot components, relative paths, and missing final line feeds are rejected before file comparisons begin.

```text
EPH-BASELINE	1
<64 hexadecimal digest characters>	/etc/pam.d/login
<64 hexadecimal digest characters>	/usr/lib/systemd/system/example.service
```

Place literal tab characters at the separators. The angle-bracket descriptions above are placeholders for real digest values. A manifest can cover bootloader, kernel, initramfs, loader, PAM, scheduled-task, systemd, and other regular files selected by an approved policy. It does not interpret configuration semantics or check digital package signatures.

```sh
./build/ephedrine --json -d fi_file_baseline \
  --baseline approved-files.tsv \
  --baseline-digest "$TRUSTED_MANIFEST_SHA256" \
  --filesystem-root /mnt/acquired-filesystem
```

Every pathname is resolved beneath the opened filesystem root. Intermediate and final symlinks are rejected so a link in an acquired image cannot redirect the comparison into the analysis host. References to intentionally managed symlinks need a policy for their resolved regular-file targets. Files changing during hashing, unsupported file types, and unreadable content reduce coverage explicitly. Changed digests produce HIGH baseline-discrepancy findings. A missing expected file produces a discrepancy and incomplete coverage. Approved updates, image completeness, and policy version must be checked before attribution to malware.

Native SHA-256 streaming and byte hashing follow FIPS 180-4 and are tested against independent standard-library known answers at block boundaries and across larger inputs. They add no runtime crypto library dependency to ordinary scans. Hashing establishes the selected comparison result and does not authenticate the acquisition path or the administrative channel that supplied the expected digest.

`fi_process_mappings` reads executable mapping metadata for process leaders visible through the selected proc mount. It counts executable, anonymous, memfd-backed, and deleted-backed mappings. With `--verbose`, anonymous and deleted executable mappings produce INFO observations. JIT runtimes, instrumentation, sandboxing, memfd software loading, and ordinary software replacement can explain them.

The mapping collector does not compare process memory bytes against disk, scan all threads, infer authorization, or claim visibility outside the proc mount's namespace. Read failures and absent inventories make the check incomplete. These observations can be correlated with file-baseline and externally acquired evidence using the report's source and acquisition metadata.

Reports record source, verification scope, collection time, and coverage for every detector. `complete=true` means the selected applicable checks completed. It does not certify unsupported, skipped, or externally unverified threat classes.
