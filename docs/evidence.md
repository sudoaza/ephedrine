Signed external verifier evidence

`ev_signed_receipt` authenticates a statement issued by an operator-trusted external verifier. It supports boot, firmware, hypervisor/host, and telemetry scopes. This component verifies the statement's signature, freshness, and expected identity bindings. It does not parse a TPM quote, inspect firmware hardware, or independently establish that a hypervisor is trustworthy.

A verifier bridge can use an established system such as Keylime or a provider's attestation service. Before issuing a statement, that bridge must perform the appropriate evidence verification. For measured boot this includes enrolled device identity, a fresh challenge, TPM quote verification, event-log reconciliation, and approved measurement policy. For host or firmware evidence, its policy must state the actual acquisition and trust boundaries. A bridge must preserve those scopes when producing the receipt.

The public key is provisioned independently by the operator. A payload cannot supply its own trusted key. The scanner uses `/usr/bin/openssl` for established RSA or EC public-key signature verification with SHA-256. OpenSSL is required only when this optional integration is configured. The default static scanner remains self-contained when external receipt verification is not configured. Ed25519, DSA, and other key types are outside this adapter's supported key contract.

The receipt, detached binary signature, and PEM public-key inputs must be regular files of at most 16 KiB. Symlinks and special files are rejected. The scanner copies each file into a sealed in-memory file before executing OpenSSL. Verification and parsing therefore use the same receipt bytes even if an input pathname is replaced during the scan. The subprocess uses a fixed executable and argument array, with no shell, a restricted environment, and a bounded execution timeout.

The receipt is a versioned UTF-8/ASCII TSV format. Each line contains a field name, one literal tab, a value, and a line feed. Every required field occurs exactly once. Unknown fields, duplicate fields, blank lines, extra tabs, embedded NULs, CRLF, missing final line feeds, unsupported scopes, and invalid numbers are rejected. Identity fields are 1–127 characters drawn from ASCII letters, digits, dot, underscore, colon, and hyphen. The challenge nonce requires at least 32 characters. Use a securely generated fresh challenge from the verifier workflow.

All scopes require these fields.

| Field | Meaning |
|---|---|
| `version` | Exactly `1`. |
| `device` | Enrolled device identity, matched against `--expected-device`. |
| `policy` | Versioned approved verifier policy, matched against `--expected-policy`. |
| `nonce` | Current challenge, matched against `--expected-nonce`. |
| `issued` | Receipt issuance time in Unix seconds. |
| `expires` | Exclusive expiration time in Unix seconds. |
| `scope` | Exactly `boot`, `firmware`, `hypervisor`, or `telemetry`. |
| `verdict` | Exactly `pass`, `fail`, or `unknown`. |
| `acquisition_id` | Identifier for the evidence acquisition, matched if `--acquisition-id` is set. |
| `boot_id` | Identifier for the boot described by the verifier. This is recorded as scope metadata. |
| `evidence_sha256` | Lowercase SHA-256 hex digest of the evidence evaluated by the verifier. |

The signature covers the exact receipt bytes, including every delimiter and final line feed. `evidence_sha256` identifies the acquisition artifact evaluated by the verifier. With `--evidence-artifact <path>`, the scanner hashes the supplied regular file after authenticating the statement and its identity/freshness bindings, then requires its SHA-256 to match the signed digest. An unreadable or mismatched artifact produces DEGRADED status and cannot yield an accepted passing statement. Without this option, only the signed digest assertion is recorded. The scanner does not retrieve the artifact automatically or repeat the verifier's hardware evaluation. Coverage metadata records the scope and full digest first, followed by artifact-check selection and identity bindings.

The default maximum age is 300 seconds. `--evidence-max-age` accepts 1–86400 seconds. The scanner checks receipt age and expiry and requires a strictly positive receipt validity interval bounded by that same maximum age. At most 30 seconds of future issuance clock skew is tolerated. Expired and zero-lifetime receipts always fail. Device, policy, nonce, and an explicitly supplied acquisition identity must all match.

Each scan must use a new expected challenge from the trusted verifier workflow. The scanner does not maintain a persistent used-nonce database. Reusing an expected nonce can accept the same still-fresh signed receipt again. Stateful challenge issuance and consumption belong to the external verifier or its client. The scanner's nonce check cannot compensate for a caller that reuses challenges.

The `telemetry` scope additionally requires all of these fields. They are rejected in other scopes.

| Field | Meaning |
|---|---|
| `seq_first` | First sequence number observed by the witness. Nonempty windows use sequence numbers starting at one or above. |
| `seq_last` | Last sequence number observed by the witness. |
| `events` | Number of events received in the window. |
| `lost` | Reported event losses in the window. |
| `heartbeat` | Most recent witness heartbeat in Unix seconds. It must precede or equal issuance and satisfy the maximum-age bound. |

For a nonempty healthy window, `events` equals `seq_last - seq_first + 1`, with zero reported loss. An empty healthy window uses zero for first, last, and event count. Reversed ranges, inconsistent counts, numeric overflow, and stale heartbeats are rejected. A signed window with gaps or reported losses produces a MEDIUM monitoring-health finding and DEGRADED status. Loss may result from overload, network outages, collection faults, or tampering. It does not establish a rootkit.

Example invocation for an already issued receipt follows.

```sh
./build/ephedrine --json -e evidence \
  --evidence verifier-receipt.tsv \
  --evidence-signature verifier-receipt.sig \
  --evidence-key enrolled-verifier.pub \
  --expected-device machine-17 \
  --expected-policy approved-boot-policy-v3 \
  --expected-nonce "$CURRENT_VERIFIER_CHALLENGE" \
  --acquisition-id capture-42 \
  --evidence-artifact capture-42.bin
```

Absent configuration is reported as SKIPPED in an ordinary scan. Explicitly requesting the evidence engine or detector without its inputs produces DEGRADED status. Unavailable OpenSSL, authentication failure, malformed receipts, mismatched expectations, stale evidence, and unknown verdicts also make the check incomplete. They are not converted into successful integrity results.

A fully bound authenticated statement carries `verification=signature_verified`. If an artifact was supplied, that marker also requires its digest to match. A `pass` verdict establishes that the trusted verifier signed an approving statement for the supplied scope and expected policy. A `fail` verdict creates a HIGH policy-failure finding. It attributes that conclusion to the external verifier and does not label the machine as infected. Valid signatures with rejected bindings or failed artifact checks never receive the fully verified marker.

The key, challenge, policy expectations, and analysis environment are part of the trust boundary. Run verification on a trusted analysis system when the inspected host's kernel may be compromised. An authenticated statement from a compromised or incorrectly configured signer can still be false. A remote collector's signed telemetry describes what that collector observed, with the independent observation path explicitly defined by its policy.

Regression coverage lives in `tests/test_evidence.py`. It generates temporary RSA and EC keys and benign statements. It exercises valid and failing scoped verdicts, tampered bytes, wrong pinned keys, missing signatures, stale and future receipts, zero validity intervals, binding mismatches, artifact matches/mismatches/unavailability, long identity metadata, malformed authenticated payloads, continuity gaps, loss, heartbeat freshness, symlink rejection, and input bounds. No hardware quote, firmware image, or real host attestation is fabricated by these tests.

For receipt results, `observed_at` is the signed receipt issuance time. It does not establish when the underlying hardware or system measurement was acquired. The signed boot identity is retained as metadata and is not compared with an independently supplied expected boot identity. Use the external policy and acquisition contract to define that association. Top-level report metadata identifies an external statement when only this detector is selected.
