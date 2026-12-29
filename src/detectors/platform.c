#define _GNU_SOURCE
#include "ephedrine.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* These collectors never flash firmware, change EFI variables, or infer a
 * trusted host from guest-visible strings. Local observations retain that scope. */
static void platform_evidence(eph_detector_result_t *res, const char *source,
                              const char *verification, const char *coverage) {
    eph_fmt(res->source, sizeof(res->source), "%s", source);
    eph_fmt(res->verification, sizeof(res->verification), "%s", verification);
    eph_fmt(res->coverage, sizeof(res->coverage), "%s", coverage);
    res->observed_at = (uint64_t)time(NULL);
}

static bool absent(int rc) {
    return rc == -ENOENT || rc == -ENOTDIR;
}

static int read_text(const char *path, char *out, size_t capacity) {
    char *raw = NULL;
    size_t length = 0;
    int rc = eph_raw_read_file(path, &raw, &length);
    if (rc < 0) return rc;
    if (!length || length >= capacity || memchr(raw, 0, length)) {
        free(raw);
        return -EINVAL;
    }
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
            free(raw);
            return -EINVAL;
        }
    }
    while (length && isspace((unsigned char)raw[length - 1])) length--;
    size_t start = 0;
    while (start < length && isspace((unsigned char)raw[start])) start++;
    if (start == length) { free(raw); return -EINVAL; }
    memcpy(out, raw + start, length - start);
    out[length - start] = 0;
    free(raw);
    return 0;
}

static void inventory_finding(const eph_ctx_t *ctx, eph_report_t *report,
                              const char *detector, const char *title,
                              const char *path, const char *value) {
    if (!ctx->verbose) return;
    const char *technique = !strcmp(detector, "pl_firmware_integrity") ? "T17" :
                            !strcmp(detector, "pl_virtualization_context") ? "T18" : "T16";
    eph_report_add_finding(report, detector, EPH_ENGINE_PLATFORM, technique,
                          EPH_SEV_INFO, title, path, value);
}

static int read_efi_bit(const char *path, unsigned int *value) {
    char *raw = NULL;
    size_t length = 0;
    int rc = eph_raw_read_file(path, &raw, &length);
    if (rc < 0) return rc;
    /* efivarfs files contain a four-byte attributes prefix and one-byte value. */
    if (length != 5 || (unsigned char)raw[4] > 1) {
        free(raw);
        return -EINVAL;
    }
    *value = (unsigned char)raw[4];
    free(raw);
    return 0;
}

static int run_boot_posture(const eph_ctx_t *ctx, eph_report_t *report,
                            eph_detector_result_t *res) {
    platform_evidence(res, "local kernel EFI/sysfs/securityfs observations", "local-observation",
        "Boot security posture only. No TPM quote, event-log replay, authenticated boot-file baseline, or boot-chain integrity verdict.");
    char path[640], value[512];
    eph_fmt(path, sizeof(path), "%s/firmware/efi", ctx->sys_root);
    eph_strset_t efi_entries;
    eph_strset_init(&efi_entries);
    int efi_rc = eph_raw_list_dir(path, &efi_entries);
    bool efi = efi_rc == 0;
    eph_strset_free(&efi_entries);
    size_t errors = efi_rc < 0 && !absent(efi_rc) ? 1 : 0;
    size_t logs = 0, tpms = 0, sources = 0;
    unsigned int secure = 0, setup = 0;
    if (efi) {
        const char *names[] = {"SecureBoot", "SetupMode"};
        unsigned int *bits[] = {&secure, &setup};
        for (size_t i = 0; i < 2; i++) {
            eph_fmt(path, sizeof(path), "%s/firmware/efi/efivars/%s-8be4df61-93ca-11d2-aa0d-00e098032b8c", ctx->sys_root, names[i]);
            if (read_efi_bit(path, bits[i]) < 0) { errors++; continue; }
            sources++;
            eph_fmt(value, sizeof(value), "%s=%u; local firmware-variable observation", names[i], *bits[i]);
            inventory_finding(ctx, report, "pl_boot_posture", "UEFI boot security setting observed", path, value);
            if ((i == 0 && !secure) || (i == 1 && setup)) {
                eph_report_add_finding(report, "pl_boot_posture", EPH_ENGINE_PLATFORM, "T16",
                    EPH_SEV_LOW, i == 0 ? "UEFI Secure Boot is disabled" : "UEFI Setup Mode is enabled", path,
                    "Security posture observation. Legitimate configuration and recovery modes can produce this state; it does not establish compromise.");
            }
        }
    }

    eph_fmt(path, sizeof(path), "%s/module/module/parameters/sig_enforce", ctx->sys_root);
    int rc = read_text(path, value, sizeof(value));
    if (!rc) {
        if (strcmp(value, "Y") && strcmp(value, "N") && strcmp(value, "1") && strcmp(value, "0")) errors++;
        else {
            sources++;
            inventory_finding(ctx, report, "pl_boot_posture", "Module signature enforcement setting observed", path, value);
            if (!strcmp(value, "N") || !strcmp(value, "0")) {
                eph_report_add_finding(report, "pl_boot_posture", EPH_ENGINE_PLATFORM, "T16", EPH_SEV_LOW,
                    "Module signature enforcement is disabled", path,
                    "This is a defense configuration finding. It is not evidence that an untrusted module has loaded.");
            }
        }
    } else if (!absent(rc)) errors++;

    eph_fmt(path, sizeof(path), "%s/kernel/security/lockdown", ctx->sys_root);
    rc = read_text(path, value, sizeof(value));
    if (!rc) {
        char *open = strchr(value, '['), *close = open ? strchr(open, ']') : NULL;
        if (!open || !close || strchr(open + 1, '[') || strchr(close + 1, ']')) errors++;
        else {
            *close = 0;
            const char *mode = open + 1;
            if (strcmp(mode, "none") && strcmp(mode, "integrity") && strcmp(mode, "confidentiality")) errors++;
            else {
                sources++;
                inventory_finding(ctx, report, "pl_boot_posture", "Kernel lockdown setting observed", path, mode);
            }
        }
    } else if (!absent(rc)) errors++;

    eph_fmt(path, sizeof(path), "%s/kernel/security/ima/ascii_runtime_measurements", ctx->sys_root);
    bool ima = eph_raw_path_exists(path);
    if (ima) {
        sources++;
        inventory_finding(ctx, report, "pl_boot_posture", "IMA measurement interface is visible", path,
            "Interface presence only. Measurement records, effective appraisal policy, and attestation have not been verified.");
    }

    eph_strset_t devices;
    eph_strset_init(&devices);
    eph_fmt(path, sizeof(path), "%s/class/tpm", ctx->sys_root);
    rc = eph_raw_list_dir(path, &devices);
    if (!rc) {
        for (size_t i = 0; i < devices.count; i++) {
            const char *name = devices.items[i];
            if (strncmp(name, "tpm", 3) || !eph_is_numeric(name + 3)) continue;
            tpms++;
            sources++;
            eph_fmt(path, sizeof(path), "%s/kernel/security/%s/binary_bios_measurements", ctx->sys_root, name);
            char *raw = NULL;
            size_t length = 0;
            int log_rc = eph_raw_read_file(path, &raw, &length);
            if (!log_rc && length) {
                logs++;
                inventory_finding(ctx, report, "pl_boot_posture", "TPM boot event log is readable", path,
                    "Availability observation only. No event-log replay, quote verification, device enrollment, freshness, or measurement-policy evaluation was performed.");
            } else if (!absent(log_rc)) errors++;
            free(raw);
        }
    } else if (!absent(rc)) errors++;
    eph_strset_free(&devices);

    if (errors) res->status = EPH_STATUS_DEGRADED;
    else if (!sources && !efi) res->status = EPH_STATUS_SKIPPED;
    eph_fmt(res->status_note, sizeof(res->status_note),
        "efi=%s posture_sources=%zu tpm_devices=%zu readable_event_logs=%zu ima_interface=%s errors=%zu; local posture only, attestation unconfigured",
        efi ? "present" : "not-visible", sources, tpms, logs, ima ? "present" : "not-visible", errors);
    return 0;
}

static int read_digest(const char *path, char digest[65]) {
    char text[512];
    int rc = read_text(path, text, sizeof(text));
    if (rc < 0) return rc;
    if (strlen(text) != 64) return -EINVAL;
    for (size_t i = 0; i < 64; i++) {
        if (!isxdigit((unsigned char)text[i])) return -EINVAL;
        digest[i] = (char)tolower((unsigned char)text[i]);
    }
    digest[64] = 0;
    return 0;
}

static int run_firmware_integrity(const eph_ctx_t *ctx, eph_report_t *report,
                                  eph_detector_result_t *res) {
    platform_evidence(res, "local DMI/NVMe inventory; optional acquisition artifact", "unverified-inventory",
        "Version inventory only unless an acquisition image and operator reference digest are supplied. No direct flash readback, installed-image binding, vendor authentication, or hardware protection evaluation.");
    static const char *const fields[] = {
        "sys_vendor", "product_name", "bios_vendor", "bios_version", "bios_date", "board_name", "board_version"
    };
    char path[640], value[512];
    size_t versions = 0, errors = 0;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        eph_fmt(path, sizeof(path), "%s/class/dmi/id/%s", ctx->sys_root, fields[i]);
        int rc = read_text(path, value, sizeof(value));
        if (!rc) {
            versions++;
            inventory_finding(ctx, report, "pl_firmware_integrity", "Platform firmware inventory field observed", path, value);
        } else if (!absent(rc)) errors++;
    }
    eph_strset_t devices;
    eph_strset_init(&devices);
    eph_fmt(path, sizeof(path), "%s/class/nvme", ctx->sys_root);
    int rc = eph_raw_list_dir(path, &devices);
    if (!rc) {
        for (size_t i = 0; i < devices.count; i++) {
            eph_fmt(path, sizeof(path), "%s/class/nvme/%s/firmware_rev", ctx->sys_root, devices.items[i]);
            int item_rc = read_text(path, value, sizeof(value));
            if (!item_rc) {
                versions++;
                inventory_finding(ctx, report, "pl_firmware_integrity", "NVMe firmware revision observed", path, value);
            } else if (!absent(item_rc)) errors++;
        }
    } else if (!absent(rc)) errors++;
    eph_strset_free(&devices);

    if (!ctx->firmware_image_path[0] && !ctx->firmware_baseline_path[0]) {
        res->status = errors ? EPH_STATUS_DEGRADED : EPH_STATUS_SKIPPED;
        eph_fmt(res->status_note, sizeof(res->status_note),
            "inventory_fields=%zu errors=%zu; firmware artifact verification unconfigured", versions, errors);
        return 0;
    }
    if (!ctx->firmware_image_path[0] || !ctx->firmware_baseline_path[0]) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->status_note, sizeof(res->status_note), "both firmware image and operator baseline digest are required");
        return 0;
    }
    char expected[65], actual[65];
    rc = read_digest(ctx->firmware_baseline_path, expected);
    if (!rc) rc = eph_sha256_file(ctx->firmware_image_path, actual);
    platform_evidence(res, ctx->firmware_image_path, "operator-reference-digest",
        "SHA-256 comparison of the supplied acquisition artifact with the supplied operator digest. Reference authenticity and binding to installed firmware are not established.");
    if (rc < 0) {
        res->status = EPH_STATUS_DEGRADED;
        eph_fmt(res->verification, sizeof(res->verification), "not-performed");
        eph_fmt(res->status_note, sizeof(res->status_note), "firmware artifact verification unavailable: %s", strerror(-rc));
        return 0;
    }
    eph_fmt(res->verification, sizeof(res->verification), "%s",
        strcmp(actual, expected) ? "operator-reference-mismatch" : "operator-reference-match");
    if (strcmp(actual, expected)) {
        eph_report_add_finding(report, "pl_firmware_integrity", EPH_ENGINE_PLATFORM, "T17", EPH_SEV_HIGH,
            "Supplied firmware artifact differs from operator baseline", ctx->firmware_image_path,
            "Artifact digest mismatch. Legitimate firmware updates, an incorrect reference, or changed acquisition can explain the result. It does not establish installed firmware compromise.");
    } else {
        inventory_finding(ctx, report, "pl_firmware_integrity", "Supplied firmware artifact matches operator baseline",
            ctx->firmware_image_path, "Exact SHA-256 digest match to the supplied operator reference. Vendor authenticity and installed firmware contents remain unverified.");
    }
    if (errors) res->status = EPH_STATUS_DEGRADED;
    eph_fmt(res->status_note, sizeof(res->status_note),
        "artifact_sha256=%s operator_reference=%s match=%s inventory_fields=%zu inventory_errors=%zu acquisition_id=%s",
        actual, expected, strcmp(actual, expected) ? "no" : "yes", versions, errors,
        ctx->acquisition_id[0] ? ctx->acquisition_id : "unspecified");
    return 0;
}

static int run_virtualization_context(const eph_ctx_t *ctx, eph_report_t *report,
                                      eph_detector_result_t *res) {
    platform_evidence(res, "local cpuinfo/sysfs/DMI observations", "unverified-context",
        "Virtualization context only. This collector does not verify provider, host, confidential-VM, or hypervisor integrity attestation. External verifier evidence is reported separately.");
    char path[640], value[512];
    size_t hints = 0, errors = 0;
    eph_fmt(path, sizeof(path), "%s/hypervisor/type", ctx->sys_root);
    int rc = read_text(path, value, sizeof(value));
    if (!rc) {
        hints++;
        inventory_finding(ctx, report, "pl_virtualization_context", "Hypervisor interface identifies virtualization context", path, value);
    } else if (!absent(rc)) errors++;

    eph_fmt(path, sizeof(path), "%s/cpuinfo", ctx->proc_root);
    char *cpuinfo = NULL;
    size_t length = 0;
    rc = eph_raw_read_file(path, &cpuinfo, &length);
    if (!rc && length && !memchr(cpuinfo, 0, length)) {
        bool hypervisor = false;
        char *save = NULL;
        for (char *word = strtok_r(cpuinfo, " \t\r\n:", &save); word; word = strtok_r(NULL, " \t\r\n:", &save)) {
            if (!strcmp(word, "hypervisor")) { hypervisor = true; break; }
        }
        if (hypervisor) {
            hints++;
            inventory_finding(ctx, report, "pl_virtualization_context", "CPU information reports a hypervisor flag", path,
                "Guest-visible context hint. Legitimate virtualization commonly produces this flag; its presence or absence does not establish host integrity.");
        }
    } else errors++;
    free(cpuinfo);
    const char *const dmi[] = {"sys_vendor", "product_name"};
    for (size_t i = 0; i < sizeof(dmi) / sizeof(dmi[0]); i++) {
        eph_fmt(path, sizeof(path), "%s/class/dmi/id/%s", ctx->sys_root, dmi[i]);
        rc = read_text(path, value, sizeof(value));
        if (!rc) inventory_finding(ctx, report, "pl_virtualization_context", "Virtualization context inventory field observed", path, value);
        else if (!absent(rc)) errors++;
    }
    res->status = errors ? EPH_STATUS_DEGRADED : EPH_STATUS_SKIPPED;
    eph_fmt(res->status_note, sizeof(res->status_note),
        "virtualization_hints=%zu read_errors=%zu; host integrity attestation is outside this collector; absence of hints is not a trusted-host verdict", hints, errors);
    return 0;
}

static const eph_detector_t g_platform_detectors[] = {
    { .id = "pl_boot_posture", .name = "Boot Security Posture",
      .description = "Collects local UEFI, module-signature, lockdown, IMA, and TPM log availability observations",
      .engine = EPH_ENGINE_PLATFORM, .techniques = "T16", .needs_root = false, .run = run_boot_posture },
    { .id = "pl_firmware_integrity", .name = "Firmware Acquisition Artifact Comparison",
      .description = "Inventories DMI/NVMe versions and optionally compares a supplied image with an operator digest",
      .engine = EPH_ENGINE_PLATFORM, .techniques = "T17", .needs_root = false, .run = run_firmware_integrity },
    { .id = "pl_virtualization_context", .name = "Virtualization Context",
      .description = "Collects virtualization hints and explicitly reports unavailable independent host attestation",
      .engine = EPH_ENGINE_PLATFORM, .techniques = "T18", .needs_root = false, .run = run_virtualization_context },
};

const eph_detector_t *eph_platform_detectors(size_t *count) {
    if (count) *count = sizeof(g_platform_detectors) / sizeof(g_platform_detectors[0]);
    return g_platform_detectors;
}
