#define _GNU_SOURCE
#include "ephedrine.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Optional verifier receipt integration. The default scan never executes OpenSSL.
 * Verification is over snapshots of the exact bytes that are later parsed. */
enum { RECEIPT_LIMIT = 16384, VERIFIER_TIMEOUT_STEPS = 100 };

typedef struct {
    char *bytes;
    size_t size;
    int fd;
} receipt_file_t;

static void release_file(receipt_file_t *file) {
    free(file->bytes);
    if (file->fd >= 0) close(file->fd);
    file->bytes = NULL;
    file->fd = -1;
}

static int snapshot_file(const char *path, receipt_file_t *file) {
    memset(file, 0, sizeof(*file));
    file->fd = -1;
    int input = eph_raw_openat(AT_FDCWD, path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (input < 0) return -errno;
    struct stat st;
    if (fstat(input, &st) < 0) { int error = errno; close(input); return -error; }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > RECEIPT_LIMIT) {
        close(input);
        return -EINVAL;
    }
    file->bytes = malloc((size_t)st.st_size + 1);
    if (!file->bytes) { close(input); return -ENOMEM; }
    size_t read_size = 0;
    while (read_size < (size_t)st.st_size) {
        ssize_t n = syscall(SYS_read, input, file->bytes + read_size, (size_t)st.st_size - read_size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(input); release_file(file); return -EIO; }
        read_size += (size_t)n;
    }
    char extra;
    ssize_t tail;
    do { tail = syscall(SYS_read, input, &extra, 1); } while (tail < 0 && errno == EINTR);
    close(input);
    if (tail != 0) { release_file(file); return -EIO; }
    file->bytes[read_size] = 0;
    file->size = read_size;
    file->fd = (int)syscall(SYS_memfd_create, "ephedrine-receipt", MFD_ALLOW_SEALING);
    if (file->fd < 0) { int error = errno; release_file(file); return -error; }
    size_t written = 0;
    while (written < read_size) {
        ssize_t n = write(file->fd, file->bytes + written, read_size - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { release_file(file); return -EIO; }
        written += (size_t)n;
    }
    if (lseek(file->fd, 0, SEEK_SET) < 0 ||
        fcntl(file->fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) < 0) {
        int error = errno;
        release_file(file);
        return -error;
    }
    return 0;
}

static int openssl_command(char *const args[], int input, int output) {
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (!pid) {
        int null = eph_raw_openat(AT_FDCWD, "/dev/null", O_RDWR);
        if (null < 0 || dup2(input >= 0 ? input : null, STDIN_FILENO) < 0 ||
            dup2(output >= 0 ? output : null, STDOUT_FILENO) < 0 ||
            dup2(null, STDERR_FILENO) < 0) _exit(126);
        if (null > STDERR_FILENO) close(null);
        char *const environment[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", "OPENSSL_CONF=/dev/null", NULL};
        execve("/usr/bin/openssl", args, environment);
        _exit(127);
    }
    int status = 0;
    for (unsigned int step = 0; step < VERIFIER_TIMEOUT_STEPS; step++) {
        pid_t rc = waitpid(pid, &status, WNOHANG);
        if (rc == pid) return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -EKEYREJECTED;
        if (rc < 0 && errno != EINTR) { int error = errno; kill(pid, SIGKILL); waitpid(pid, NULL, 0); return -error; }
        struct timespec delay = { .tv_sec = 0, .tv_nsec = 100000000 };
        while (nanosleep(&delay, &delay) < 0 && errno == EINTR) {}
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    return -ETIMEDOUT;
}

/* Inspect the standard SubjectPublicKeyInfo produced by OpenSSL, solely to
 * restrict this adapter to RSA and EC public keys. Cryptographic operations
 * remain in the established provider. */
static bool der_value(const unsigned char *data, size_t size, size_t *at,
                      unsigned char tag, const unsigned char **value, size_t *length) {
    if (*at >= size || data[(*at)++] != tag || *at >= size) return false;
    size_t n = data[(*at)++];
    if (n & 0x80) {
        size_t octets = n & 0x7f;
        if (!octets || octets > 4 || octets > size - *at) return false;
        n = 0;
        for (size_t i = 0; i < octets; i++) n = (n << 8) | data[(*at)++];
    }
    if (n > size - *at) return false;
    *value = data + *at;
    *length = n;
    *at += n;
    return true;
}

static int accepted_key(const char *key_path) {
    int output = (int)syscall(SYS_memfd_create, "ephedrine-spki", MFD_CLOEXEC);
    if (output < 0) return -errno;
    char *const args[] = {"openssl", "pkey", "-pubin", "-in", (char *)key_path, "-outform", "DER", NULL};
    int rc = openssl_command(args, -1, output);
    unsigned char data[4096];
    ssize_t n = rc < 0 ? -1 : pread(output, data, sizeof(data), 0);
    struct stat st;
    if (rc < 0 || n <= 0 || fstat(output, &st) < 0 || st.st_size != n) { close(output); return -EKEYREJECTED; }
    close(output);
    const unsigned char *outer, *algorithm, *oid;
    size_t outer_size, algorithm_size, oid_size, at = 0, nested = 0;
    if (!der_value(data, (size_t)n, &at, 0x30, &outer, &outer_size) || at != (size_t)n ||
        !der_value(outer, outer_size, &nested, 0x30, &algorithm, &algorithm_size)) return -EKEYREJECTED;
    at = 0;
    if (!der_value(algorithm, algorithm_size, &at, 0x06, &oid, &oid_size)) return -EKEYREJECTED;
    static const unsigned char rsa[] = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01};
    static const unsigned char rsa_pss[] = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0a};
    static const unsigned char ec[] = {0x2a,0x86,0x48,0xce,0x3d,0x02,0x01};
    return (oid_size == sizeof(rsa) && !memcmp(oid, rsa, sizeof(rsa))) ||
           (oid_size == sizeof(rsa_pss) && !memcmp(oid, rsa_pss, sizeof(rsa_pss))) ||
           (oid_size == sizeof(ec) && !memcmp(oid, ec, sizeof(ec))) ? 0 : -EKEYREJECTED;
}

static int authenticate(receipt_file_t *payload, receipt_file_t *signature, receipt_file_t *key) {
    char key_path[64], signature_path[64];
    eph_fmt(key_path, sizeof(key_path), "/proc/self/fd/%d", key->fd);
    eph_fmt(signature_path, sizeof(signature_path), "/proc/self/fd/%d", signature->fd);
    int rc = accepted_key(key_path);
    if (rc < 0) return rc;
    char *const args[] = {"openssl", "dgst", "-sha256", "-verify", key_path,
                         "-signature", signature_path, NULL};
    return openssl_command(args, payload->fd, -1);
}

enum receipt_field {
    F_VERSION, F_DEVICE, F_POLICY, F_NONCE, F_ISSUED, F_EXPIRES, F_SCOPE,
    F_VERDICT, F_ACQUISITION, F_BOOT, F_DIGEST, F_FIRST, F_LAST, F_EVENTS,
    F_LOST, F_HEARTBEAT, F_COUNT
};

static const char *const field_names[F_COUNT] = {
    "version", "device", "policy", "nonce", "issued", "expires", "scope",
    "verdict", "acquisition_id", "boot_id", "evidence_sha256", "seq_first",
    "seq_last", "events", "lost", "heartbeat"
};

static bool token(const char *value) {
    size_t n = strlen(value);
    if (!n || n >= 128) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)value[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || strchr("._:-", c))) return false;
    }
    return true;
}

static bool decimal(const char *value, uint64_t *number) {
    if (!*value) return false;
    uint64_t n = 0;
    for (const char *p = value; *p; p++) {
        if (*p < '0' || *p > '9' || n > (UINT64_MAX - (unsigned)(*p - '0')) / 10) return false;
        n = n * 10 + (unsigned)(*p - '0');
    }
    *number = n;
    return true;
}

static int parse_receipt(receipt_file_t *file, char *values[F_COUNT]) {
    if (!file->size || file->bytes[file->size - 1] != '\n' || memchr(file->bytes, 0, file->size)) return -EINVAL;
    memset(values, 0, F_COUNT * sizeof(*values));
    char *cursor = file->bytes;
    char *end = file->bytes + file->size;
    while (cursor < end) {
        char *newline = memchr(cursor, '\n', (size_t)(end - cursor));
        if (!newline) return -EINVAL;
        *newline = 0;
        char *tab = strchr(cursor, '\t');
        if (!tab || strchr(tab + 1, '\t')) return -EINVAL;
        *tab = 0;
        size_t field;
        for (field = 0; field < F_COUNT; field++) if (!strcmp(cursor, field_names[field])) break;
        if (field == F_COUNT || values[field] || !tab[1] || strlen(tab + 1) >= 128) return -EINVAL;
        values[field] = tab + 1;
        cursor = newline + 1;
    }
    for (size_t i = F_VERSION; i <= F_DIGEST; i++) if (!values[i]) return -EINVAL;
    if (strcmp(values[F_VERSION], "1") || !token(values[F_DEVICE]) ||
        !token(values[F_POLICY]) || !token(values[F_NONCE]) || strlen(values[F_NONCE]) < 32 ||
        !token(values[F_ACQUISITION]) || !token(values[F_BOOT])) return -EINVAL;
    if (strlen(values[F_DIGEST]) != 64) return -EINVAL;
    for (size_t i = 0; i < 64; i++) {
        char c = values[F_DIGEST][i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return -EINVAL;
    }
    bool telemetry = !strcmp(values[F_SCOPE], "telemetry");
    if (!telemetry && strcmp(values[F_SCOPE], "boot") && strcmp(values[F_SCOPE], "firmware") && strcmp(values[F_SCOPE], "hypervisor")) return -EINVAL;
    if (strcmp(values[F_VERDICT], "pass") && strcmp(values[F_VERDICT], "fail") && strcmp(values[F_VERDICT], "unknown")) return -EINVAL;
    for (size_t i = F_FIRST; i < F_COUNT; i++) if ((values[i] != NULL) != telemetry) return -EINVAL;
    return 0;
}

static int reject(eph_detector_result_t *res, const char *message) {
    res->status = EPH_STATUS_DEGRADED;
    eph_fmt(res->status_note, sizeof(res->status_note), "%s", message);
    return 0;
}

static int run_signed_receipt(const eph_ctx_t *ctx, eph_report_t *report, eph_detector_result_t *res) {
    eph_fmt(res->coverage, sizeof(res->coverage), "optional signed external verifier statement; no direct TPM or hypervisor verification");
    eph_fmt(res->verification, sizeof(res->verification), "unverified");
    if (!ctx->evidence_path[0] && !ctx->evidence_signature_path[0] && !ctx->evidence_key_path[0] && !ctx->evidence_artifact_path[0] &&
        !ctx->expected_nonce[0] && !ctx->expected_device[0] && !ctx->expected_policy[0]) {
        if (ctx->engine_filter == EPH_ENGINE_EVIDENCE || !strcmp(ctx->detector_filter, "ev_signed_receipt"))
            return reject(res, "signed external evidence was requested but no receipt is configured");
        res->status = EPH_STATUS_SKIPPED;
        eph_fmt(res->status_note, sizeof(res->status_note), "no signed external verifier receipt configured");
        return 0;
    }
    eph_fmt(res->source, sizeof(res->source), "%s", ctx->evidence_path);
    if (!ctx->evidence_path[0] || !ctx->evidence_signature_path[0] || !ctx->evidence_key_path[0] ||
        !token(ctx->expected_device) || !token(ctx->expected_policy) ||
        !token(ctx->expected_nonce) || strlen(ctx->expected_nonce) < 32 ||
        !ctx->evidence_max_age || ctx->evidence_max_age > 86400)
        return reject(res, "receipt requires pinned key, detached signature, expected device/policy, fresh challenge, and max age 1..86400 seconds");
    receipt_file_t payload = {.fd = -1}, signature = {.fd = -1}, key = {.fd = -1};
    int rc = snapshot_file(ctx->evidence_path, &payload);
    if (!rc) rc = snapshot_file(ctx->evidence_signature_path, &signature);
    if (!rc) rc = snapshot_file(ctx->evidence_key_path, &key);
    if (!rc) rc = authenticate(&payload, &signature, &key);
    release_file(&signature);
    release_file(&key);
    if (rc < 0) { release_file(&payload); return reject(res, "external evidence could not be authenticated with the pinned RSA/EC key and /usr/bin/openssl"); }
    eph_fmt(res->verification, sizeof(res->verification), "signature_valid_binding_pending");
    char *values[F_COUNT];
    if (parse_receipt(&payload, values) < 0) { release_file(&payload); return reject(res, "authenticated receipt has an invalid or unsupported schema"); }
    uint64_t issued = 0, expires = 0;
    time_t clock = time(NULL);
    uint64_t now = clock < 0 ? 0 : (uint64_t)clock;
    if (!now || !decimal(values[F_ISSUED], &issued) || !decimal(values[F_EXPIRES], &expires) ||
        issued > now + 30 || (issued < now && now - issued > ctx->evidence_max_age) ||
        expires <= now || expires <= issued || expires - issued > ctx->evidence_max_age ||
        strcmp(values[F_DEVICE], ctx->expected_device) || strcmp(values[F_POLICY], ctx->expected_policy) ||
        strcmp(values[F_NONCE], ctx->expected_nonce) ||
        (ctx->acquisition_id[0] && strcmp(values[F_ACQUISITION], ctx->acquisition_id))) {
        release_file(&payload);
        return reject(res, "authenticated receipt failed freshness, device, policy, nonce, or acquisition binding");
    }
    bool telemetry = !strcmp(values[F_SCOPE], "telemetry");
    uint64_t first = 0, last = 0, events = 0, lost = 0, heartbeat = 0;
    if (telemetry && (!decimal(values[F_FIRST], &first) || !decimal(values[F_LAST], &last) ||
        !decimal(values[F_EVENTS], &events) || !decimal(values[F_LOST], &lost) ||
        !decimal(values[F_HEARTBEAT], &heartbeat) || heartbeat > issued ||
        (heartbeat < now && now - heartbeat > ctx->evidence_max_age) ||
        (events && (!first || last < first || events > last - first + 1)) ||
        (!events && (first || last)))) {
        release_file(&payload);
        return reject(res, "authenticated telemetry receipt has inconsistent counters or a stale heartbeat");
    }
    eph_fmt(res->coverage, sizeof(res->coverage), "scope=%s digest=%s artifact_check=%s device=%s policy=%s acquisition=%s boot=%s",
            values[F_SCOPE], values[F_DIGEST], ctx->evidence_artifact_path[0] ? "required" : "not_requested",
            values[F_DEVICE], values[F_POLICY], values[F_ACQUISITION], values[F_BOOT]);
    if (ctx->evidence_artifact_path[0]) {
        char actual[65];
        int artifact_rc = eph_sha256_file(ctx->evidence_artifact_path, actual);
        if (artifact_rc < 0 || strcmp(actual, values[F_DIGEST])) {
            eph_fmt(res->verification, sizeof(res->verification), "%s",
                    artifact_rc < 0 ? "signature_valid_artifact_unavailable" : "signature_valid_artifact_mismatch");
            release_file(&payload);
            return reject(res, "authenticated statement does not bind the supplied readable acquisition artifact");
        }
    }
    const char *technique = telemetry ? "T15" : !strcmp(values[F_SCOPE], "boot") ? "T16" :
                            !strcmp(values[F_SCOPE], "firmware") ? "T17" : "T18";
    eph_fmt(res->verification, sizeof(res->verification), "signature_verified");
    res->observed_at = issued;
    if (!strcmp(values[F_VERDICT], "fail")) {
        eph_report_add_finding(report, "ev_signed_receipt", EPH_ENGINE_EVIDENCE, technique,
            EPH_SEV_HIGH, "Authenticated external verifier reports a policy failure", ctx->evidence_path,
            "The pinned verifier signed a failing verdict for the expected device, policy, challenge, and acquisition. Investigate the stated scope; this alone does not attribute a rootkit.");
    } else if (!strcmp(values[F_VERDICT], "unknown")) {
        res->status = EPH_STATUS_DEGRADED;
    }
    if (telemetry && (lost || (events && events != last - first + 1))) {
        res->status = EPH_STATUS_DEGRADED;
        eph_report_add_finding(report, "ev_signed_receipt", EPH_ENGINE_EVIDENCE, "T15",
            EPH_SEV_MEDIUM, "Authenticated witness reports incomplete telemetry", ctx->evidence_path,
            "The signed event window contains sequence gaps or reported loss. Causes include overload, outages, collection faults, and tampering; corroboration is required.");
    }
    eph_fmt(res->status_note, sizeof(res->status_note),
            "authenticated %s verifier statement verdict=%s issued=%llu; signature establishes origin, not measurement truth",
            values[F_SCOPE], values[F_VERDICT], (unsigned long long)issued);
    release_file(&payload);
    return 0;
}

static const eph_detector_t g_evidence_detectors[] = {
    {
        .id = "ev_signed_receipt",
        .name = "Signed External Verifier Evidence",
        .description = "Authenticates fresh scoped verifier statements and checks telemetry continuity",
        .engine = EPH_ENGINE_EVIDENCE,
        .techniques = "T15,T16,T17,T18",
        .needs_root = false,
        .run = run_signed_receipt,
    },
};

const eph_detector_t *eph_evidence_detectors(size_t *count) {
    if (count) *count = sizeof(g_evidence_detectors) / sizeof(g_evidence_detectors[0]);
    return g_evidence_detectors;
}
