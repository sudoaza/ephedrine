#include "eph_tpm.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static int run_quote(const eph_ctx_t *ctx, eph_report_t *report, eph_detector_result_t *result) {
    bool supplied = ctx->tpm_quote_path[0] || ctx->tpm_signature_path[0] || ctx->tpm_ak_path[0] ||
        ctx->tpm_pcrs_path[0] || ctx->tpm_policy_path[0] || ctx->tpm_nonce[0];
    eph_fmt(result->source, sizeof(result->source), "%s", ctx->tpm_quote_path[0] ? ctx->tpm_quote_path : "no TPM quote supplied");
    eph_fmt(result->verification, sizeof(result->verification), "not_verified");
    eph_fmt(result->coverage, sizeof(result->coverage),
        "Native TPM2 quote verification against an explicitly enrolled AK and exact SHA256 PCR policy. No automatic AK enrollment, EK certification, event-log replay, or proof of unmeasured runtime integrity.");
    if (!supplied) {
        result->status = eph_evidence_mode_requested(ctx, "ev_tpm_quote") ? EPH_STATUS_DEGRADED : EPH_STATUS_SKIPPED;
        eph_fmt(result->status_note, sizeof(result->status_note), "TPM quote evidence and enrollment policy not configured");
        return 0;
    }
    eph_tpm_verdict_t verdict;
    int rc = eph_tpm_quote_verify(ctx, &verdict);
    if (!rc) {
        eph_fmt(result->verification, sizeof(result->verification), "quote_and_policy_verified");
        eph_fmt(result->status_note, sizeof(result->status_note),
            "%s AK_SPKI_SHA256=%s PCR_mask=%06x clock_safe=%s; caller must issue and retire fresh challenges",
            verdict.scheme, verdict.ak_sha256, verdict.pcr_mask, verdict.clock_safe ? "yes" : "no");
        return 0;
    }
    result->status = EPH_STATUS_DEGRADED;
    eph_fmt(result->status_note, sizeof(result->status_note), "%s", verdict.detail);
    if (verdict.failure == EPH_TPM_FAILURE_SIGNATURE || verdict.failure == EPH_TPM_FAILURE_NONCE ||
        verdict.failure == EPH_TPM_FAILURE_PCR_BINDING || verdict.failure == EPH_TPM_FAILURE_POLICY) {
        eph_report_add_finding(report, "ev_tpm_quote", EPH_ENGINE_EVIDENCE, "T16", EPH_SEV_HIGH,
            "TPM quote evidence failed enrollment or binding validation", ctx->tpm_quote_path, verdict.detail);
    }
    return 0;
}

static const eph_detector_t detectors[] = {
    { .id = "ev_tpm_quote", .name = "Native TPM2 quote verification", .description = "Verifies enrolled AK signature, qualifyingData challenge, selected PCR digest and explicit boot policy", .engine = EPH_ENGINE_EVIDENCE, .techniques = "T16", .needs_root = false, .run = run_quote },
};

const eph_detector_t *eph_tpm_detectors(size_t *count) {
    if (count) *count = sizeof(detectors) / sizeof(detectors[0]);
    return detectors;
}
