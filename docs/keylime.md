# Live Keylime verifier integration

`ev_keylime_live` performs a read-only HTTPS request to an already configured Keylime verifier. It evaluates that verifier's current state for one enrolled agent, binds the returned TPM policy to an operator-approved digest, and checks when a successful attestation last occurred. It neither enrolls an agent nor changes verifier policy.

This is a live authenticated verifier-state assertion. It is separate from Ephedrine's signed statement import and native offline TPM quote checks. A successful response establishes what the configured trusted verifier currently reports. Ephedrine does not issue a new quote challenge through this GET request, repeat Keylime's quote verification, or assert that all firmware and runtime components were measured.

The supported wire contract is Keylime's API `2.4` single-agent route. It was checked against upstream commit [dff46f8d2d703df26e14ca973f00dfec59a78366](https://github.com/keylime/keylime/tree/dff46f8d2d703df26e14ca973f00dfec59a78366).

- [api_version.py](https://github.com/keylime/keylime/blob/dff46f8d2d703df26e14ca973f00dfec59a78366/keylime/api_version.py) explicitly lists `2.4` as supported. That revision's current version is `2.6`.
- [AgentsHandler.get](https://github.com/keylime/keylime/blob/dff46f8d2d703df26e14ca973f00dfec59a78366/keylime/cloud_verifier_tornado.py#L579) handles `GET /v2.4/agents/<agent_id>` and returns one agent's status inside the normal JSON envelope.
- [process_get_status](https://github.com/keylime/keylime/blob/dff46f8d2d703df26e14ca973f00dfec59a78366/keylime/cloud_verifier_common.py#L285) supplies operational state, TPM policy, attestation count, and last successful attestation time.
- [states.py](https://github.com/keylime/keylime/blob/dff46f8d2d703df26e14ca973f00dfec59a78366/keylime/common/states.py) defines the numeric pull-mode operational states.

There is no automatic version negotiation or fallback. Other API versions are reported as unsupported until their contract is validated. The endpoint must be an HTTPS origin such as `https://verifier.example:8881`. User information, query strings, fragments, and URL path prefixes are rejected. The enrolled agent identifier is a single route component using ASCII letters, digits, dot, underscore, or hyphen, with a maximum length of 127. Dot-only navigation components are rejected.

Example invocation follows. Provision the verifier CA and approved policy digest independently through the deployment's trusted configuration process.

```sh
./build/ephedrine --json -d ev_keylime_live \
  --keylime-url https://verifier.example:8881 \
  --keylime-agent 00112233-4455-6677-8899-aabbccddeeff \
  --keylime-ca verifier-ca.pem \
  --keylime-client-cert verifier-client.pem \
  --keylime-client-key verifier-client.key \
  --keylime-policy-digest "$APPROVED_TPM_POLICY_SHA256" \
  --keylime-max-age 300
```

Server certificate-chain and hostname validation are mandatory. The explicit CA file supplies the trust bundle, with the default certificate-directory search disabled. TLS 1.2 or newer is required. Native OpenSSL initialization disables ambient configuration loading before initializing libcurl, so `OPENSSL_CONF` cannot replace the detector's provider configuration. Client certificate and key are optional as a pair, for deployments using mutual TLS. Redirects and all environment-derived proxies are disabled. The request uses GET, requests JSON, and sends cache-control headers. Connection setup is bounded to three seconds, total request time to five seconds, and a stalled response to the low-speed timeout. Response bodies are limited to 64 KiB. No insecure TLS option is provided.

The ordinary single-agent response currently does not contain an `agent_id`. Identity therefore binds to the authenticated verifier origin and the exact requested single-agent route. If a response includes an additional `agent_id`, it must match. A verifier's bulk-agent response is outside this contract.

The required response envelope has integer `code=200`, string `status="Success"`, and an object `results`. The client checks these required result fields.

| Field | Accepted meaning |
|---|---|
| `operational_state` | A supported integer pull-mode state. |
| `attestation_count` | A nonnegative integer count. A healthy result requires at least one successful attestation. |
| `last_successful_attestation` | Unix seconds as an integer. A healthy result requires a nonzero timestamp at or before the local clock, within `--keylime-max-age`. |
| `tpm_policy` | A JSON string containing the enrolled TPM policy. Its decoded string bytes must match the pinned SHA-256. |
| `attestation_status` | Optional in the supported v2 contract. If present, a healthy result requires string `PASS`. |

The response parser accepts other upstream metadata fields, while rejecting malformed JSON, duplicate decoded object keys at every nesting level, malformed UTF-8 and Unicode escapes, embedded NULs, excessive nesting, and node-count limits. Required state/count/time fields cannot be floats, booleans, strings, or nulls.

Keylime normally stores `tpm_policy` as a JSON-encoded string and returns that string unchanged. The policy fingerprint is SHA-256 of that decoded string's UTF-8 bytes, including its original inner whitespace and ordering. The client does not strip whitespace, canonicalize, or reserialize the policy before hashing. Compute the expected digest from approved enrollment configuration. Automatically learning a digest from an unreviewed live response would remove the intended policy binding.

The decoded policy must also be a valid JSON object with a nonzero hexadecimal `mask` selecting supported PCR indices 0–23. Every selected PCR must have a matching numeric key and a nonempty array of expected hexadecimal digests. The PCR key set must exactly match the mask. Expected digest lengths are 40, 64, 96, or 128 hexadecimal characters, corresponding to the supported policy representations. Mask-only selections, missing value lists, and inconsistent masks are unsupported. A `mask` of `0x0` can be legitimate in other Keylime deployments, including configurations whose meaningful checks live in separate IMA or measured-boot policies. Those separate policy objects are not pinned or evaluated by this integration, so such profiles remain explicitly unsupported here. The selected TPM-policy fingerprint does not establish that the verifier's independent IMA or measured-boot policy matches an approved baseline.

State handling is deliberately bounded by the validated profile.

| State | Result |
|---|---|
| `3`, GET_QUOTE | Accepted as authenticated current verifier state plus recent historical success, with a pinned meaningful current policy, positive success count, and compatible optional attestation status. |
| `4`, `5`, `6`, retry or provisioning | DEGRADED, even if an earlier success is still recent. |
| `7`, FAILED | DEGRADED generic monitoring, communication, or verifier failure. This state can result from exhausted communication or provisioning retries. An optional `attestation_status` of `FAIL` does not distinguish these causes or establish an invalid quote. |
| `9`, INVALID_QUOTE | A HIGH authenticated invalid-quote finding attributed to the verifier, without inferring a particular rootkit or policy revision for that failure. |
| `10`, TENANT_FAILED | DEGRADED stopped or tenant-terminated monitoring. This state can result from stopping monitoring and does not establish an attestation failure. |
| `0`, `1`, `2`, `8`, pending or inactive states | DEGRADED. |
| Unknown values or null | DEGRADED. Newer push-mode records with a null operational state are outside this pull-mode adapter. |

The default maximum successful-attestation age is 300 seconds. Values from 1–86400 are accepted. Local and verifier clocks must be synchronized. Unsupported policy or response formats, unavailable verifier, TLS failures, non-200 HTTP responses, stale successful timestamps, and parsing failures never become healthy integrity results.

The accepted verification marker is `tls_authenticated_verifier_state`. Coverage records the enrolled route identity, exact current TPM policy digest, operational state, historical attestation count, and historical successful-attestation timestamp. The report's collection time describes this HTTPS observation. The timestamp in coverage describes the verifier's last successful attestation. These times answer different questions.

The status response does not bind that historical success to the currently returned policy revision. A configuration update can expose a newly selected policy alongside an older success timestamp. This adapter therefore reports authenticated current verifier state plus recent historical success. Establishing which policy revision was evaluated by that historical attestation requires the verifier's history or separately bound native quote evidence.

Tests in `tests/test_keylime.py` perform actual HTTPS and mutual-TLS requests against a loopback schema fixture with temporary certificates. They cover certificate and hostname rejection, missing client authentication, redirects, stale/future evidence, operational-state handling, policy and optional agent identity mismatches, malformed and duplicated JSON, body bounds, environmental proxies, and request timeouts. They do not claim that a real Keylime deployment, agent, or hardware TPM was exercised.
