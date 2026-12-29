#include "eph_tpm.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rsa.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum {
    TPM_SHA256 = 0x000b,
    TPM_RSASSA = 0x0014,
    TPM_RSAPSS = 0x0016,
    TPM_ECDSA = 0x0018,
    TPM_ST_QUOTE = 0x8018,
    PCR_COUNT = 24,
    SHA256_BYTES = 32,
    MAX_FILE = 16384
};

typedef struct { unsigned char *data; size_t size; } bytes_t;
typedef struct { const unsigned char *p; size_t size; } cursor_t;
typedef struct {
    const unsigned char *signed_data, *nonce, *digest;
    size_t signed_size, nonce_size;
    uint32_t selection;
    uint64_t clock, firmware;
    bool safe;
} quote_t;
typedef struct {
    uint16_t algorithm;
    const unsigned char *rsa, *r, *s;
    size_t rsa_size, r_size, s_size;
} signature_t;
typedef struct { unsigned char values[PCR_COUNT][SHA256_BYTES]; uint32_t mask; } pcrs_t;

static int fail(eph_tpm_verdict_t *v, eph_tpm_failure_t failure, int error, const char *detail) {
    v->failure = failure;
    eph_fmt(v->detail, sizeof(v->detail), "%s", detail);
    return -error;
}

/* Capture each bounded input once. Later parsing and verification use these bytes. */
static int input_file(const char *path, size_t limit, bytes_t *bytes) {
    memset(bytes, 0, sizeof(*bytes));
    if (!path || !*path) return -EINVAL;
    int fd = eph_raw_openat(AT_FDCWD, path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) < 0) { int error = errno; close(fd); return -error; }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 || (uint64_t)st.st_size > limit) { close(fd); return -EINVAL; }
    bytes->data = malloc((size_t)st.st_size + 1);
    if (!bytes->data) { close(fd); return -ENOMEM; }
    size_t offset = 0;
    while (offset < (size_t)st.st_size) {
        ssize_t n = read(fd, bytes->data + offset, (size_t)st.st_size - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { free(bytes->data); bytes->data = NULL; close(fd); return -EIO; }
        offset += (size_t)n;
    }
    unsigned char extra;
    ssize_t tail;
    do { tail = read(fd, &extra, 1); } while (tail < 0 && errno == EINTR);
    close(fd);
    if (tail != 0) { free(bytes->data); bytes->data = NULL; return -EIO; }
    bytes->data[offset] = 0;
    bytes->size = offset;
    return 0;
}

static bool take(cursor_t *c, size_t size, const unsigned char **out) {
    if (size > c->size) return false;
    if (out) *out = c->p;
    c->p += size;
    c->size -= size;
    return true;
}

static bool integer(cursor_t *c, size_t size, uint64_t *value) {
    const unsigned char *p;
    if (size > 8 || !take(c, size, &p)) return false;
    *value = 0;
    for (size_t i = 0; i < size; i++) *value = (*value << 8) | p[i];
    return true;
}

static bool tpm2b(cursor_t *c, size_t max, const unsigned char **data, size_t *size) {
    uint64_t n;
    if (!integer(c, 2, &n) || n > max || !take(c, (size_t)n, data)) return false;
    *size = (size_t)n;
    return true;
}

static int parse_quote(const bytes_t *bytes, quote_t *quote) {
    memset(quote, 0, sizeof(*quote));
    const unsigned char *raw = bytes->data;
    size_t size = bytes->size;
    /* A raw TPMS_ATTEST begins with ff544347, which cannot be this bounded wrapper length. */
    if (size >= 2 && (((size_t)raw[0] << 8) | raw[1]) == size - 2) { raw += 2; size -= 2; }
    quote->signed_data = raw;
    quote->signed_size = size;
    cursor_t c = { raw, size };
    uint64_t value;
    const unsigned char *ignored;
    size_t ignored_size;
    if (!integer(&c, 4, &value) || value != 0xff544347 ||
        !integer(&c, 2, &value) || value != TPM_ST_QUOTE ||
        !tpm2b(&c, 68, &ignored, &ignored_size) ||
        !tpm2b(&c, 64, &quote->nonce, &quote->nonce_size) ||
        !integer(&c, 8, &quote->clock) || !integer(&c, 4, &value) ||
        !integer(&c, 4, &value) || !integer(&c, 1, &value) || value > 1) return -EINVAL;
    quote->safe = value != 0;
    if (!integer(&c, 8, &quote->firmware) || !integer(&c, 4, &value)) return -EINVAL;
    if (value != 1) return -ENOTSUP;
    if (!integer(&c, 2, &value)) return -EINVAL;
    if (value != TPM_SHA256) return -ENOTSUP;
    if (!integer(&c, 1, &value)) return -EINVAL;
    if (value != 3) return -ENOTSUP;
    const unsigned char *selection;
    if (!take(&c, 3, &selection)) return -EINVAL;
    quote->selection = selection[0] | ((uint32_t)selection[1] << 8) | ((uint32_t)selection[2] << 16);
    size_t digest_size;
    if (!quote->selection || !tpm2b(&c, SHA256_BYTES, &quote->digest, &digest_size) || digest_size != SHA256_BYTES || c.size) return -EINVAL;
    return 0;
}

static int parse_signature(const bytes_t *bytes, signature_t *signature) {
    memset(signature, 0, sizeof(*signature));
    cursor_t c = { bytes->data, bytes->size };
    uint64_t algorithm, hash;
    if (!integer(&c, 2, &algorithm) || !integer(&c, 2, &hash)) return -EINVAL;
    if (hash != TPM_SHA256) return -ENOTSUP;
    signature->algorithm = (uint16_t)algorithm;
    switch (algorithm) {
    case TPM_RSASSA:
    case TPM_RSAPSS:
        if (!tpm2b(&c, 512, &signature->rsa, &signature->rsa_size) || !signature->rsa_size) return -EINVAL;
        break;
    case TPM_ECDSA:
        if (!tpm2b(&c, 66, &signature->r, &signature->r_size) || !signature->r_size ||
            !tpm2b(&c, 66, &signature->s, &signature->s_size) || !signature->s_size) return -EINVAL;
        break;
    default: return -ENOTSUP;
    }
    return c.size ? -EINVAL : 0;
}

static int nibble(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hex_bytes(const char *text, size_t length, unsigned char *out) {
    for (size_t i = 0; i < length; i += 2) {
        int hi = nibble((unsigned char)text[i]), lo = nibble((unsigned char)text[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i / 2] = (unsigned char)((hi << 4) | lo);
    }
    return true;
}

static int parse_pcrs(bytes_t *file, bool policy, pcrs_t *pcrs) {
    memset(pcrs, 0, sizeof(*pcrs));
    if (!file->size || file->data[file->size - 1] != '\n' || file->data[0] == '\n' ||
        memchr(file->data, 0, file->size) || memchr(file->data, '\r', file->size) ||
        strstr((char *)file->data, "\n\n")) return -EINVAL;
    char *save = NULL;
    char *line = strtok_r((char *)file->data, "\n", &save);
    if (!line || strcmp(line, policy ? "EPH_TPM_POLICY_V1" : "EPH_TPM_PCRS_V1")) return -EINVAL;
    bool selection_seen = false;
    uint32_t policy_mask = 0;
    while ((line = strtok_r(NULL, "\n", &save))) {
        if (policy && !strncmp(line, "selection\t", 10)) {
            if (selection_seen || strlen(line + 10) != 6) return -EINVAL;
            unsigned char selection[3];
            if (!hex_bytes(line + 10, 6, selection)) return -EINVAL;
            policy_mask = ((uint32_t)selection[0] << 16) | ((uint32_t)selection[1] << 8) | selection[2];
            selection_seen = true;
            continue;
        }
        if (strncmp(line, "sha256\t", 7)) return -EINVAL;
        char *index = line + 7, *tab = strchr(index, '\t');
        if (!tab || tab == index || tab - index > 2 || (tab - index > 1 && *index == '0') || strlen(tab + 1) != 64) return -EINVAL;
        unsigned value = 0;
        for (char *p = index; p < tab; p++) {
            if (*p < '0' || *p > '9') return -EINVAL;
            value = value * 10 + (unsigned)(*p - '0');
        }
        if (value >= PCR_COUNT || (pcrs->mask & (1u << value)) || !hex_bytes(tab + 1, 64, pcrs->values[value])) return -EINVAL;
        pcrs->mask |= 1u << value;
    }
    if (!pcrs->mask || (policy && (!selection_seen || pcrs->mask != policy_mask))) return -EINVAL;
    return 0;
}

static int verify_signature(OSSL_LIB_CTX *library, const bytes_t *key_bytes, const quote_t *quote,
                            const signature_t *signature, eph_tpm_verdict_t *verdict) {
    BIO *bio = BIO_new_mem_buf(key_bytes->data, (int)key_bytes->size);
    EVP_PKEY *key = bio ? PEM_read_bio_PUBKEY_ex(bio, NULL, NULL, NULL, library, "provider=default") : NULL;
    if (!key) { BIO_free(bio); return -EINVAL; }
    /* Reject trailing non-whitespace and concatenated alternative keys. */
    char tail[256];
    int n;
    bool trailing = false;
    while ((n = BIO_read(bio, tail, sizeof(tail))) > 0) for (int i = 0; i < n; i++) if (!isspace((unsigned char)tail[i])) trailing = true;
    BIO_free(bio);
    if (trailing) { EVP_PKEY_free(key); return -EINVAL; }
    unsigned char *spki = NULL;
    int spki_size = i2d_PUBKEY(key, &spki);
    unsigned char fingerprint[32];
    size_t fingerprint_size = sizeof(fingerprint);
    if (spki_size <= 0 || EVP_Q_digest(library, "SHA256", "provider=default", spki, (size_t)spki_size, fingerprint, &fingerprint_size) != 1 || fingerprint_size != sizeof(fingerprint)) {
        OPENSSL_free(spki);
        EVP_PKEY_free(key);
        return -EIO;
    }
    OPENSSL_free(spki);
    for (size_t i = 0; i < sizeof(fingerprint); i++) eph_fmt(verdict->ak_sha256 + i * 2, 3, "%02x", fingerprint[i]);
    EVP_MD_CTX *digest = EVP_MD_CTX_new();
    EVP_PKEY_CTX *key_context = NULL;
    unsigned char *der = NULL;
    size_t signature_size = signature->rsa_size;
    const unsigned char *signature_data = signature->rsa;
    int rc = -EKEYREJECTED;
    if (!digest) { rc = -ENOMEM; goto done; }
    if (signature->algorithm == TPM_ECDSA) {
        if (!EVP_PKEY_is_a(key, "EC")) goto done;
        int width = (EVP_PKEY_get_bits(key) + 7) / 8;
        if (width <= 0 || signature->r_size > (size_t)width || signature->s_size > (size_t)width) goto done;
        BIGNUM *r = BN_bin2bn(signature->r, (int)signature->r_size, NULL);
        BIGNUM *s = BN_bin2bn(signature->s, (int)signature->s_size, NULL);
        ECDSA_SIG *ecdsa = ECDSA_SIG_new();
        if (!r || !s || !ecdsa) { BN_free(r); BN_free(s); ECDSA_SIG_free(ecdsa); rc = -ENOMEM; goto done; }
        if (ECDSA_SIG_set0(ecdsa, r, s) != 1) { BN_free(r); BN_free(s); ECDSA_SIG_free(ecdsa); goto done; }
        int size = i2d_ECDSA_SIG(ecdsa, &der);
        ECDSA_SIG_free(ecdsa);
        if (size <= 0) goto done;
        signature_data = der;
        signature_size = (size_t)size;
        eph_fmt(verdict->scheme, sizeof(verdict->scheme), "ECDSA_SHA256");
    } else {
        if (!EVP_PKEY_is_a(key, "RSA") || signature_size != (size_t)EVP_PKEY_get_size(key)) goto done;
        eph_fmt(verdict->scheme, sizeof(verdict->scheme), "%s", signature->algorithm == TPM_RSAPSS ? "RSAPSS_SHA256" : "RSASSA_SHA256");
    }
    if (EVP_DigestVerifyInit_ex(digest, &key_context, "SHA256", library, "provider=default", key, NULL) != 1) { rc = -ENOTSUP; goto done; }
    if (signature->algorithm == TPM_RSASSA && EVP_PKEY_CTX_set_rsa_padding(key_context, RSA_PKCS1_PADDING) <= 0) { rc = -ENOTSUP; goto done; }
    if (signature->algorithm == TPM_RSAPSS &&
        (EVP_PKEY_CTX_set_rsa_padding(key_context, RSA_PKCS1_PSS_PADDING) <= 0 ||
         EVP_PKEY_CTX_set_rsa_pss_saltlen(key_context, SHA256_BYTES) <= 0 ||
         EVP_PKEY_CTX_set_rsa_mgf1_md_name(key_context, "SHA256", "provider=default") <= 0)) { rc = -ENOTSUP; goto done; }
    int verified = EVP_DigestVerify(digest, signature_data, signature_size, quote->signed_data, quote->signed_size);
    rc = verified == 1 ? 0 : verified == 0 ? -EKEYREJECTED : -EIO;
done:
    OPENSSL_free(der);
    EVP_MD_CTX_free(digest);
    EVP_PKEY_free(key);
    return rc;
}

int eph_tpm_quote_verify(const eph_ctx_t *ctx, eph_tpm_verdict_t *verdict) {
    if (!ctx || !verdict) return -EINVAL;
    memset(verdict, 0, sizeof(*verdict));
    bytes_t quote_file = {0}, signature_file = {0}, key_file = {0}, pcr_file = {0}, policy_file = {0};
    quote_t quote;
    signature_t signature;
    pcrs_t actual, expected;
    OSSL_LIB_CTX *library = NULL;
    OSSL_PROVIDER *provider = NULL;
    EVP_MD *sha256 = NULL;
    EVP_MD_CTX *composite = NULL;
    int rc = -EINVAL;
    size_t nonce_length = strlen(ctx->tpm_nonce);
    unsigned char nonce[64];
    if (!nonce_length || nonce_length > 128 || (nonce_length & 1) || !hex_bytes(ctx->tpm_nonce, nonce_length, nonce))
        return fail(verdict, EPH_TPM_FAILURE_INPUT, EINVAL, "a nonempty even-length hexadecimal nonce of at most 64 bytes is required");
    if (input_file(ctx->tpm_quote_path, 4096, &quote_file) < 0 ||
        input_file(ctx->tpm_signature_path, 2048, &signature_file) < 0 ||
        input_file(ctx->tpm_ak_path, MAX_FILE, &key_file) < 0 ||
        input_file(ctx->tpm_pcrs_path, MAX_FILE, &pcr_file) < 0 ||
        input_file(ctx->tpm_policy_path, MAX_FILE, &policy_file) < 0) {
        rc = fail(verdict, EPH_TPM_FAILURE_INPUT, EINVAL, "bounded quote, signature, enrolled AK, PCR values, and policy files are required");
        goto done;
    }
    rc = parse_quote(&quote_file, &quote);
    if (!rc) rc = parse_signature(&signature_file, &signature);
    if (rc < 0) {
        rc = fail(verdict, rc == -ENOTSUP ? EPH_TPM_FAILURE_UNSUPPORTED : EPH_TPM_FAILURE_INPUT,
            rc == -ENOTSUP ? ENOTSUP : EINVAL, "unsupported or malformed TPM quote/signature encoding");
        goto done;
    }
    verdict->clock = quote.clock;
    verdict->firmware_version = quote.firmware;
    verdict->clock_safe = quote.safe;
    verdict->pcr_mask = quote.selection;
    /* All cryptographic operations use the established native provider. No configuration or verifier process is loaded. */
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1 ||
        !(library = OSSL_LIB_CTX_new()) || !(provider = OSSL_PROVIDER_load(library, "default"))) {
        rc = fail(verdict, EPH_TPM_FAILURE_RUNTIME, EIO, "native OpenSSL verification provider unavailable");
        goto done;
    }
    rc = verify_signature(library, &key_file, &quote, &signature, verdict);
    if (rc < 0) {
        eph_tpm_failure_t failure = rc == -EINVAL ? EPH_TPM_FAILURE_INPUT :
            rc == -ENOTSUP ? EPH_TPM_FAILURE_UNSUPPORTED :
            rc == -EKEYREJECTED ? EPH_TPM_FAILURE_SIGNATURE : EPH_TPM_FAILURE_RUNTIME;
        rc = fail(verdict, failure, -rc, "quote signature could not be verified against the enrolled AK public key and signature scheme");
        goto done;
    }
    verdict->signature_valid = true;
    if (quote.nonce_size != nonce_length / 2 || CRYPTO_memcmp(quote.nonce, nonce, quote.nonce_size)) {
        rc = fail(verdict, EPH_TPM_FAILURE_NONCE, EKEYREJECTED, "signed qualifyingData does not match the supplied challenge");
        goto done;
    }
    verdict->nonce_valid = true;
    if (parse_pcrs(&pcr_file, false, &actual) < 0 || parse_pcrs(&policy_file, true, &expected) < 0) {
        rc = fail(verdict, EPH_TPM_FAILURE_INPUT, EINVAL, "malformed SHA256 PCR values or enrollment policy");
        goto done;
    }
    if (actual.mask != quote.selection) {
        rc = fail(verdict, EPH_TPM_FAILURE_INPUT, EINVAL, "PCR input must contain exactly the quote's selected SHA256 PCRs");
        goto done;
    }
    sha256 = EVP_MD_fetch(library, "SHA256", "provider=default");
    composite = EVP_MD_CTX_new();
    if (!sha256 || !composite || EVP_DigestInit_ex(composite, sha256, NULL) != 1) {
        rc = fail(verdict, EPH_TPM_FAILURE_RUNTIME, EIO, "native PCR composite digest unavailable");
        goto done;
    }
    for (unsigned i = 0; i < PCR_COUNT; i++) if (actual.mask & (1u << i)) {
        if (EVP_DigestUpdate(composite, actual.values[i], SHA256_BYTES) != 1) {
            rc = fail(verdict, EPH_TPM_FAILURE_RUNTIME, EIO, "native PCR composite digest failed");
            goto done;
        }
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned digest_size = 0;
    if (EVP_DigestFinal_ex(composite, digest, &digest_size) != 1 || digest_size != SHA256_BYTES) {
        rc = fail(verdict, EPH_TPM_FAILURE_RUNTIME, EIO, "native PCR composite digest failed");
        goto done;
    }
    if (CRYPTO_memcmp(digest, quote.digest, SHA256_BYTES)) {
        rc = fail(verdict, EPH_TPM_FAILURE_PCR_BINDING, EKEYREJECTED, "supplied PCR values do not reproduce the signed quote digest");
        goto done;
    }
    verdict->pcr_digest_valid = true;
    if (expected.mask != quote.selection) {
        rc = fail(verdict, EPH_TPM_FAILURE_POLICY, EKEYREJECTED, "signed quote selection does not match the enrolled policy mask");
        goto done;
    }
    for (unsigned i = 0; i < PCR_COUNT; i++) if ((expected.mask & (1u << i)) && CRYPTO_memcmp(expected.values[i], actual.values[i], SHA256_BYTES)) {
        rc = fail(verdict, EPH_TPM_FAILURE_POLICY, EKEYREJECTED, "quote-bound PCR value does not match the enrolled policy");
        goto done;
    }
    verdict->policy_valid = true;
    verdict->failure = EPH_TPM_FAILURE_NONE;
    eph_fmt(verdict->detail, sizeof(verdict->detail), "signature, challenge, exact SHA256 selection, PCR composite, and enrolled policy verified");
    rc = 0;
done:
    free(quote_file.data);
    free(signature_file.data);
    free(key_file.data);
    free(pcr_file.data);
    free(policy_file.data);
    EVP_MD_CTX_free(composite);
    EVP_MD_free(sha256);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(library);
    return rc;
}
