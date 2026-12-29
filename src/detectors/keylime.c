#define _GNU_SOURCE
#include "ephedrine.h"
#include "eph_keylime.h"

#include <curl/curl.h>
#include <openssl/ssl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

enum { KEYLIME_BODY_LIMIT = 65536 };
typedef struct { char bytes[KEYLIME_BODY_LIMIT + 1]; size_t used; } response_t;

static size_t receive_body(char *data, size_t size, size_t count, void *userdata) {
    response_t *response = userdata;
    if (size && count > SIZE_MAX / size) return 0;
    size_t length = size * count;
    if (length > KEYLIME_BODY_LIMIT - response->used) return 0;
    memcpy(response->bytes + response->used, data, length);
    response->used += length;
    response->bytes[response->used] = 0;
    return length;
}

static bool agent_id_valid(const char *id) {
    size_t n = strlen(id);
    if (!n || n >= 128 || !strcmp(id, ".") || !strcmp(id, "..")) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) return false;
    }
    return true;
}

static char *endpoint(const eph_ctx_t *ctx) {
    CURLU *url = curl_url();
    if (!url) return NULL;
    char *scheme = NULL, *host = NULL, *path = NULL, *disallowed = NULL, *result = NULL;
    if (curl_url_set(url, CURLUPART_URL, ctx->keylime_url, 0) != CURLUE_OK ||
        curl_url_get(url, CURLUPART_SCHEME, &scheme, 0) != CURLUE_OK || strcmp(scheme, "https") ||
        curl_url_get(url, CURLUPART_HOST, &host, 0) != CURLUE_OK || !*host ||
        curl_url_get(url, CURLUPART_PATH, &path, 0) != CURLUE_OK || strcmp(path, "/")) goto done;
    CURLUPart forbidden[] = {CURLUPART_USER, CURLUPART_PASSWORD, CURLUPART_OPTIONS, CURLUPART_QUERY, CURLUPART_FRAGMENT};
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
        if (curl_url_get(url, forbidden[i], &disallowed, 0) == CURLUE_OK) goto done;
    }
    char route[256];
    eph_fmt(route, sizeof(route), "/v%s/agents/%s", ctx->keylime_api_version, ctx->keylime_agent_id);
    if (curl_url_set(url, CURLUPART_PATH, route, 0) != CURLUE_OK ||
        curl_url_get(url, CURLUPART_URL, &result, 0) != CURLUE_OK) result = NULL;
done:
    curl_free(scheme);
    curl_free(host);
    curl_free(path);
    curl_free(disallowed);
    curl_url_cleanup(url);
    return result;
}

static int unavailable(eph_detector_result_t *res, const char *why) {
    res->status = EPH_STATUS_DEGRADED;
    eph_fmt(res->status_note, sizeof(res->status_note), "%s", why);
    return 0;
}

static bool policy_mask(const eph_json_value_t *policy) {
    const eph_json_value_t *mask = eph_keylime_json_get(policy, "mask");
    if (!mask || mask->kind != EPH_JSON_STRING || strncmp(mask->text, "0x", 2)) return false;
    const char *p = mask->text + 2;
    if (!*p) return false;
    uint64_t value = 0;
    for (; *p; p++) {
        unsigned int digit;
        if (*p >= '0' && *p <= '9') digit = (unsigned)(*p - '0');
        else if (*p >= 'a' && *p <= 'f') digit = (unsigned)(*p - 'a') + 10;
        else if (*p >= 'A' && *p <= 'F') digit = (unsigned)(*p - 'A') + 10;
        else return false;
        if (value > (UINT64_MAX - digit) / 16) return false;
        value = value * 16 + digit;
    }
    if (!value || value > 0xffffff) return false;
    uint64_t selected = 0;
    for (size_t i = 0; i < policy->count; i++) {
        const char *key = policy->keys[i];
        if (!strcmp(key, "mask")) continue;
        if (!*key || (key[0] == '0' && key[1])) return false;
        unsigned int pcr = 0;
        for (const char *digit = key; *digit; digit++) {
            if (*digit < '0' || *digit > '9' || pcr > 23) return false;
            pcr = pcr * 10 + (unsigned)(*digit - '0');
        }
        if (pcr > 23) return false;
        const eph_json_value_t *allowlist = policy->children[i];
        if (allowlist->kind != EPH_JSON_ARRAY || !allowlist->count || allowlist->count > 128) return false;
        for (size_t j = 0; j < allowlist->count; j++) {
            const eph_json_value_t *digest = allowlist->children[j];
            if (digest->kind != EPH_JSON_STRING) return false;
            size_t length = strlen(digest->text);
            if (length != 40 && length != 64 && length != 96 && length != 128) return false;
            for (size_t k = 0; k < length; k++) {
                char c = digest->text[k];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
            }
        }
        selected |= 1ULL << pcr;
    }
    return selected == value;
}

static int evaluate(const eph_ctx_t *ctx, response_t *response,
                    eph_report_t *report, eph_detector_result_t *res) {
    eph_json_value_t *root = eph_keylime_json_parse(response->bytes, response->used);
    if (!root || root->kind != EPH_JSON_OBJECT) { eph_keylime_json_free(root); return unavailable(res, "Keylime response is malformed, duplicated, or outside JSON bounds"); }
    uint64_t code = 0;
    const eph_json_value_t *status = eph_keylime_json_get(root, "status");
    const eph_json_value_t *results = eph_keylime_json_get(root, "results");
    if (!eph_keylime_json_uint(eph_keylime_json_get(root, "code"), &code) || code != 200 ||
        !status || status->kind != EPH_JSON_STRING || strcmp(status->text, "Success") ||
        !results || results->kind != EPH_JSON_OBJECT) {
        eph_keylime_json_free(root);
        return unavailable(res, "Keylime did not return a successful single-agent status envelope");
    }
    const eph_json_value_t *agent = eph_keylime_json_get(results, "agent_id");
    if (agent && (agent->kind != EPH_JSON_STRING || strcmp(agent->text, ctx->keylime_agent_id))) {
        eph_keylime_json_free(root);
        return unavailable(res, "Keylime response agent identity conflicts with the enrolled single-agent route");
    }
    const eph_json_value_t *tpm_policy = eph_keylime_json_get(results, "tpm_policy");
    eph_json_value_t *policy = tpm_policy && tpm_policy->kind == EPH_JSON_STRING ?
        eph_keylime_json_parse(tpm_policy->text, strlen(tpm_policy->text)) : NULL;
    if (!policy || policy->kind != EPH_JSON_OBJECT || !policy_mask(policy)) {
        eph_keylime_json_free(policy);
        eph_keylime_json_free(root);
        return unavailable(res, "unsupported TPM policy format or PCR selection; this profile requires a nonzero PCR mask and excludes separate IMA/MB policies");
    }
    eph_keylime_json_free(policy);
    char digest[65];
    eph_sha256_bytes(tpm_policy->text, strlen(tpm_policy->text), digest);
    if (strcasecmp(digest, ctx->keylime_policy_digest)) {
        eph_keylime_json_free(root);
        return unavailable(res, "Keylime TPM policy differs from the operator-pinned decoded-policy SHA-256");
    }
    uint64_t state = 0, last = 0, count = 0;
    if (!eph_keylime_json_uint(eph_keylime_json_get(results, "operational_state"), &state) ||
        !eph_keylime_json_uint(eph_keylime_json_get(results, "last_successful_attestation"), &last) ||
        !eph_keylime_json_uint(eph_keylime_json_get(results, "attestation_count"), &count)) {
        eph_keylime_json_free(root);
        return unavailable(res, "unsupported Keylime state/count/timestamp; null push-mode state is outside the pull-mode API contract");
    }
    const eph_json_value_t *attestation_status = eph_keylime_json_get(results, "attestation_status");
    if (attestation_status && attestation_status->kind != EPH_JSON_STRING) {
        eph_keylime_json_free(root);
        return unavailable(res, "unsupported Keylime attestation_status type");
    }
    eph_fmt(res->verification, sizeof(res->verification), "tls_authenticated_verifier_state");
    eph_fmt(res->coverage, sizeof(res->coverage),
        "live Keylime API2.4 current pull-mode state, agent=%s current_tpm_policy_sha256=%s state=%llu historical_success_count=%llu historical_last_success=%llu. Historical policy revision binding is unavailable. This GET issues no new quote challenge and excludes separate IMA/MB policy assessment.",
        ctx->keylime_agent_id, digest, (unsigned long long)state, (unsigned long long)count, (unsigned long long)last);
    if (state == 9) {
        if (attestation_status && strcmp(attestation_status->text, "FAIL")) {
            eph_keylime_json_free(root);
            return unavailable(res, "Keylime operational and attestation status fields conflict");
        }
        eph_report_add_finding(report, "ev_keylime_live", EPH_ENGINE_EVIDENCE, "T16", EPH_SEV_HIGH,
            "Authenticated Keylime verifier reports an invalid quote", ctx->keylime_agent_id,
            "The authenticated current agent record reports INVALID_QUOTE and its configured TPM policy matches the operator pin. Attribution to a policy revision or particular quote requires the verifier's history.");
        eph_fmt(res->status_note, sizeof(res->status_note), "Keylime reports INVALID_QUOTE state=%llu", (unsigned long long)state);
        eph_keylime_json_free(root);
        return 0;
    }
    if (state == 7) {
        eph_keylime_json_free(root);
        return unavailable(res, "Keylime FAILED state can reflect monitoring, communication, or verifier failure. This status does not establish an invalid quote.");
    }
    if (state == 10) {
        eph_keylime_json_free(root);
        return unavailable(res, "Keylime TENANT_FAILED state indicates stopped or tenant-terminated monitoring. No attestation failure is inferred.");
    }
    time_t clock = time(NULL);
    uint64_t now = clock < 0 ? 0 : (uint64_t)clock;
    if (state != 3 || !count || !last || !now || last > now || now - last > ctx->keylime_max_age ||
        (attestation_status && strcmp(attestation_status->text, "PASS"))) {
        eph_keylime_json_free(root);
        return unavailable(res, "Keylime agent is pending, retrying, provisioning, stopped, stale, or lacks recent historical success");
    }
    eph_fmt(res->status_note, sizeof(res->status_note),
        "Authenticated current GET_QUOTE verifier state. Historical success age=%llu seconds. Policy revision at that attestation is unavailable.", (unsigned long long)(now - last));
    eph_keylime_json_free(root);
    return 0;
}

static int run_keylime(const eph_ctx_t *ctx, eph_report_t *report, eph_detector_result_t *res) {
    eph_fmt(res->verification, sizeof(res->verification), "unverified");
    eph_fmt(res->coverage, sizeof(res->coverage), "optional live HTTPS Keylime verifier state, distinct from native TPM quote verification");
    bool configured = ctx->keylime_requested || ctx->keylime_url[0] || ctx->keylime_agent_id[0] || ctx->keylime_ca_path[0] ||
        ctx->keylime_client_cert_path[0] || ctx->keylime_client_key_path[0] || ctx->keylime_policy_digest[0];
    if (!configured) {
        if (eph_evidence_mode_requested(ctx, "ev_keylime_live"))
            return unavailable(res, "live Keylime verification was requested without endpoint, agent, CA, and pinned policy");
        res->status = EPH_STATUS_SKIPPED;
        eph_fmt(res->status_note, sizeof(res->status_note), "no live Keylime verifier configured");
        return 0;
    }
    if (!ctx->keylime_url[0] || !agent_id_valid(ctx->keylime_agent_id) || !ctx->keylime_ca_path[0] ||
        strcmp(ctx->keylime_api_version, "2.4") || !ctx->keylime_max_age || ctx->keylime_max_age > 86400 ||
        !!ctx->keylime_client_cert_path[0] != !!ctx->keylime_client_key_path[0] || strlen(ctx->keylime_policy_digest) != 64)
        return unavailable(res, "Keylime requires an HTTPS origin, enrolled agent, explicit CA, API2.4, pinned policy SHA-256, valid max age, and paired optional mTLS files");
    for (size_t i = 0; i < 64; i++) {
        char c = ctx->keylime_policy_digest[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return unavailable(res, "Keylime policy SHA-256 must contain exactly 64 hexadecimal characters");
    }
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1)
        return unavailable(res, "native TLS initialization failed");
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return unavailable(res, "libcurl initialization failed");
    char *url = endpoint(ctx);
    if (!url) { curl_global_cleanup(); return unavailable(res, "Keylime URL must be an HTTPS origin without user information, path prefix, query, or fragment"); }
    eph_fmt(res->source, sizeof(res->source), "%s", url);
    CURL *curl = curl_easy_init();
    response_t *response = calloc(1, sizeof(*response));
    struct curl_slist *headers = NULL;
    int rc = 0;
    if (!curl || !response) { rc = unavailable(res, "Keylime request allocation failed"); goto done; }
    const char *request_headers[] = {"Accept: application/json", "Cache-Control: no-store", "Pragma: no-cache"};
    for (size_t i = 0; i < sizeof(request_headers) / sizeof(request_headers[0]); i++) {
        struct curl_slist *next = curl_slist_append(headers, request_headers[i]);
        if (!next) { rc = unavailable(res, "Keylime header allocation failed"); goto done; }
        headers = next;
    }
#define SET(option, value) do { \
    CURLcode option_result = curl_easy_setopt(curl, option, value); \
    if (option_result != CURLE_OK) { \
        res->status = EPH_STATUS_DEGRADED; \
        eph_fmt(res->status_note, sizeof(res->status_note), "libcurl could not enforce %s (curl=%d)", #option, (int)option_result); \
        goto done; \
    } \
} while (0)
    SET(CURLOPT_URL, url);
    SET(CURLOPT_HTTPGET, 1L);
    SET(CURLOPT_HTTPHEADER, headers);
    SET(CURLOPT_PROXY, "");
    SET(CURLOPT_NOPROXY, "*");
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_PROTOCOLS_STR, "https");
    SET(CURLOPT_REDIR_PROTOCOLS_STR, "https");
    SET(CURLOPT_SSL_VERIFYPEER, 1L);
    SET(CURLOPT_SSL_VERIFYHOST, 2L);
    SET(CURLOPT_CAINFO, ctx->keylime_ca_path);
    SET(CURLOPT_CAPATH, NULL);
    SET(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    SET(CURLOPT_CONNECTTIMEOUT_MS, 3000L);
    SET(CURLOPT_TIMEOUT_MS, 5000L);
    SET(CURLOPT_LOW_SPEED_LIMIT, 1L);
    SET(CURLOPT_LOW_SPEED_TIME, 3L);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_WRITEFUNCTION, receive_body);
    SET(CURLOPT_WRITEDATA, response);
    SET(CURLOPT_USERAGENT, "Ephedrine-Keylime/1");
    if (ctx->keylime_client_cert_path[0]) {
        SET(CURLOPT_SSLCERT, ctx->keylime_client_cert_path);
        SET(CURLOPT_SSLKEY, ctx->keylime_client_key_path);
        SET(CURLOPT_SSLCERTTYPE, "PEM");
        SET(CURLOPT_SSLKEYTYPE, "PEM");
    }
#undef SET
    CURLcode outcome = curl_easy_perform(curl);
    long http = 0;
    char *type = NULL;
    if (outcome != CURLE_OK || curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http) != CURLE_OK || http != 200 ||
        curl_easy_getinfo(curl, CURLINFO_CONTENT_TYPE, &type) != CURLE_OK || !type ||
        strncasecmp(type, "application/json", 16) || (type[16] && type[16] != ';')) {
        eph_fmt(res->status_note, sizeof(res->status_note), "Keylime HTTPS request failed or returned unsupported status/body (curl=%d HTTP=%ld)", (int)outcome, http);
        res->status = EPH_STATUS_DEGRADED;
        goto done;
    }
    rc = evaluate(ctx, response, report, res);
done:
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    free(response);
    curl_free(url);
    curl_global_cleanup();
    return rc;
}

static const eph_detector_t detectors[] = {
    {.id="ev_keylime_live", .name="Live Keylime verifier state", .description="Read pinned-policy agent status from an authenticated Keylime HTTPS verifier",
     .engine=EPH_ENGINE_EVIDENCE, .techniques="T16", .needs_root=false, .run=run_keylime},
};
const eph_detector_t *eph_keylime_detectors(size_t *count) {
    if (count) *count = sizeof(detectors) / sizeof(detectors[0]);
    return detectors;
}
