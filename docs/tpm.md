# Native TPM2 quote verification

`ev_tpm_quote` verifies a supplied TPM2 quote with OpenSSL EVP/libcrypto linked into Ephedrine. It does not launch a verifier executable. The native verification path checks the signed quote bytes, an explicitly enrolled attestation-key public key, the caller's challenge, the selected PCR composite, and a local enrollment policy.

```bash
./build/ephedrine --json -d ev_tpm_quote \
  --tpm-quote quote.msg --tpm-signature quote.sig --tpm-ak enrolled-ak.pem \
  --tpm-pcrs observed-pcrs.tsv --tpm-policy enrolled-policy.tsv \
  --tpm-nonce 8fe91d2071b10e15ea06f26d149354fcdd10791d5d780eb7ae03aee74138ad8b
```

All six inputs are required for an explicit verification request. An unconfigured detector is skipped during the default scan. Partial configuration, unsupported encodings, unavailable cryptographic support, or malformed inputs make verification incomplete. Signature, challenge, quote-to-PCR binding, or enrolled-policy failures produce a HIGH evidence finding and an incomplete result. A complete successful result uses `quote_and_policy_verified` and reports the SHA256 fingerprint of the enrolled key's DER SubjectPublicKeyInfo, the selected PCR mask, and the signed clock-safe flag.

## Accepted wire formats

The quote input is the canonical, big-endian `TPMS_ATTEST` byte sequence. Its magic must be `TPM_GENERATED_VALUE` and its type must be `TPM_ST_ATTEST_QUOTE`. Ephedrine also accepts an exact `TPM2B_ATTEST` wrapper whose two-byte length equals the remaining file size. Signature verification always covers the contained `TPMS_ATTEST` bytes. The outer TPM2B length is excluded from the signed message. Trailing quote bytes, truncated fields, unsupported selection banks, and oversized fields are rejected.

The signature file contains big-endian `TPMT_SIGNATURE` data. Supported schemes are RSASSA-SHA256, RSA-PSS-SHA256, and ECDSA-SHA256. RSA-PSS uses a SHA256 MGF1 digest and a 32-byte salt. RSA signature size must match the pinned key. ECDSA component widths must fit the pinned curve. OpenSSL converts the TPM's R/S integer representation into its required DER signature encoding and performs verification. Ephedrine does not implement RSA or elliptic-curve arithmetic. Unsupported algorithms and malformed components are unavailable verification inputs.

The AK file contains a single PEM SubjectPublicKeyInfo public key. Alternative concatenated keys and trailing non-whitespace data are rejected. The enrolled key type must match the signature scheme. The verifier uses a private OpenSSL library context and the native default provider. It does not load an OpenSSL configuration or a custom verifier command.

This increment supports one SHA256 PCR bank, a three-byte PCR selection, and PCR indices 0 through 23. The quote must select at least one PCR. The verifier computes SHA256 over the concatenation of the selected 32-byte PCR values in ascending index order, then compares this digest with the quote's signed PCR digest. Supplied PCR values therefore become evidence only when this binding succeeds under the enrolled key and challenge.

## PCR values and policy

Ephedrine's PCR transport is strict TSV with LF line endings and a final LF. Empty lines, CRLF, embedded NUL bytes, duplicate indices, noncanonical decimal indices, unsupported banks, malformed digests, and extra fields are rejected. Hex digest digits may be uppercase or lowercase. Input row order does not affect the canonical ascending-index digest computation.

```text
EPH_TPM_PCRS_V1
sha256	0	0000000000000000000000000000000000000000000000000000000000000000
sha256	7	1111111111111111111111111111111111111111111111111111111111111111
```

The separators shown as `\t` above must be literal tab characters. The PCR values file must contain exactly the quote's selected PCR indices. It is an Ephedrine-specific text transport, not the binary PCR file emitted by `tpm2_quote` or `tpm2_pcrread`. A collector may convert its independently captured values into this transport, but an unsigned collector claim cannot replace the signed composite binding.

The enrollment policy declares an exact, nonempty 24-bit selection mask followed by the expected digest for every selected PCR. The mask is a six-digit hexadecimal integer, with bit zero representing PCR0. For PCR0 and PCR7 the mask is `000081`, while the TPM wire selection encodes the equivalent three bytes in little-endian bit order. Selection expansion, omitted PCRs, and policy values from a different reference state prevent a policy match.

```text
EPH_TPM_POLICY_V1
selection	000081
sha256	0	0000000000000000000000000000000000000000000000000000000000000000
sha256	7	1111111111111111111111111111111111111111111111111111111111111111
```

The same literal-tab and LF rules apply to policy files. These zero/one digest strings illustrate formatting. They are not recommended platform baselines. Enrollment must supply approved values for the target system and its expected update state.

## Enrollment, challenge, and trust limits

The AK and policy paths are explicit trust inputs. Ephedrine does not enroll a newly supplied key automatically, validate an endorsement-key certificate, prove that the private key is TPM-resident, certify an AK-to-EK relationship, or authenticate policy files on its own. Establish those associations and protect the reference files in a trusted verifier environment. A signed quote under an arbitrarily supplied key does not establish hardware origin.

The hexadecimal challenge must be nonempty, even-length, and at most 64 bytes. A trusted verifier should generate an unpredictable challenge, with 32 bytes as a suitable default, bind it to the enrolled device and request, enforce its validity interval, and retire it after use. This library checks exact `qualifyingData` equality. It does not maintain a challenge issuance database or replay cache. Reusing an old challenge can permit an old matching quote to satisfy that repeated request.

The quote's clock and firmware-version fields are signed metadata. The `clock_safe` flag is reported without treating it as proof of challenge freshness or approved firmware. Successful selected-PCR policy matching does not prove that the whole boot chain was measured correctly, replay a TPM event log, or establish that runtime kernel and firmware state remain uncompromised. It also does not establish the health of unselected PCRs, a host beneath a guest, or components outside the measurement chain.

The default verifier opens bounded regular input files once and verifies the exact captured quote bytes. It neither contacts a TPM nor asks the analysis host to generate a quote. External collectors, software-TPM interoperability fixtures, and remote attestation services can provide evidence under their own explicit enrollment and transport trust model.

## Validation

`tests/test_tpm.py` generates ephemeral RSA and EC fixture keys with OpenSSL and constructs complete TPM wire records. Native code is exercised for valid RSASSA, RSA-PSS, ECDSA, raw/wrapped messages, quote/signature tampering, nonce mismatch, PCR composite binding, exact policy selection, key/scheme mismatch, truncated and oversized fields, and malformed input files. This is functional verification against established cryptographic libraries. Software-generated fixture quotes make no hardware-origin claim.

`tests/test_tpm_swtpm.py` provides optional interoperability checks using an isolated software TPM and `tpm2-tools` when those tools are available. TPM enrollment, hardware acquisition, and production event-log policy validation remain separate operational responsibilities.
