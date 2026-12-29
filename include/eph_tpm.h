#ifndef EPH_TPM_H
#define EPH_TPM_H

#include "ephedrine.h"

typedef enum {
    EPH_TPM_FAILURE_NONE = 0,
    EPH_TPM_FAILURE_INPUT,
    EPH_TPM_FAILURE_UNSUPPORTED,
    EPH_TPM_FAILURE_SIGNATURE,
    EPH_TPM_FAILURE_NONCE,
    EPH_TPM_FAILURE_PCR_BINDING,
    EPH_TPM_FAILURE_POLICY,
    EPH_TPM_FAILURE_RUNTIME
} eph_tpm_failure_t;

typedef struct {
    bool signature_valid;
    bool nonce_valid;
    bool pcr_digest_valid;
    bool policy_valid;
    bool clock_safe;
    uint32_t pcr_mask;
    uint64_t clock;
    uint64_t firmware_version;
    eph_tpm_failure_t failure;
    char scheme[24];
    char ak_sha256[65];
    char detail[256];
} eph_tpm_verdict_t;

int eph_tpm_quote_verify(const eph_ctx_t *ctx, eph_tpm_verdict_t *verdict);
const eph_detector_t *eph_tpm_detectors(size_t *count);

#endif
