#include "eph_dkom.h"

#include <elf.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/btf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TASKS 65536u
#define VISITED_SLOTS (MAX_TASKS * 2u)

typedef struct {
    eph_btf_field_t tasks, pid, tgid, start, exit_state, cred, real_cred, thread_pid;
    eph_btf_field_t next, previous, pid_level, pid_numbers, upid_number, upid_namespace, namespace_inode;
    eph_btf_field_t cred_usage, cred_user_namespace, cred_namespace_inode, cred_uid, cred_gid;
    size_t task_size, upid_size;
} task_layout_t;

typedef struct {
    uint64_t address, start, namespace_inode, cred, real_cred;
    uint32_t pid, tgid, exit_state;
} task_record_t;

typedef struct {
    eph_kmem_t memory;
    eph_btf_t *btf;
    task_layout_t layout;
    task_record_t *tasks;
    size_t count;
    bool graph_complete;
} task_snapshot_t;

static int compare_identity(const void *left, const void *right) {
    const task_record_t *a = left, *b = right;
    if (a->pid != b->pid) return a->pid < b->pid ? -1 : 1;
    if (a->tgid != b->tgid) return a->tgid < b->tgid ? -1 : 1;
    if (a->start != b->start) return a->start < b->start ? -1 : 1;
    if (a->namespace_inode != b->namespace_inode) return a->namespace_inode < b->namespace_inode ? -1 : 1;
    return 0;
}

static bool kernel_pointer(uint64_t pointer) {
    return pointer >= 0xffff800000000000ULL && !(pointer & 7);
}

static int member(eph_btf_t *btf, const char *type, const char *name,
                  size_t size, uint32_t kind, eph_btf_field_t *field) {
    int rc = eph_btf_member(btf, type, name, field);
    if (rc < 0) return rc;
    return field->size == size && field->kind == kind ? 0 : -ENOTSUP;
}

static int read_value(const eph_kmem_t *memory, uint64_t address,
                      const eph_btf_field_t *field, uint64_t *value) {
    *value = 0;
    if (!field->size || field->size > sizeof(*value) || field->offset > UINT64_MAX - address) return -EINVAL;
    return eph_kmem_read_vaddr(memory, address + field->offset, value, field->size);
}

static int load_layout(eph_btf_t *btf, task_layout_t *l) {
    memset(l, 0, sizeof(*l));
    if (eph_btf_structure_size(btf, "task_struct", &l->task_size) < 0 || !l->task_size || l->task_size > 1024u * 1024u ||
        eph_btf_structure_size(btf, "upid", &l->upid_size) < 0 || !l->upid_size || l->upid_size > 256 ||
        eph_btf_member(btf, "task_struct", "tasks", &l->tasks) < 0 || l->tasks.kind != BTF_KIND_STRUCT ||
        member(btf, "task_struct", "pid", 4, BTF_KIND_INT, &l->pid) < 0 ||
        member(btf, "task_struct", "tgid", 4, BTF_KIND_INT, &l->tgid) < 0 ||
        member(btf, "task_struct", "start_boottime", 8, BTF_KIND_INT, &l->start) < 0 ||
        member(btf, "task_struct", "exit_state", 4, BTF_KIND_INT, &l->exit_state) < 0 ||
        member(btf, "task_struct", "cred", 8, BTF_KIND_PTR, &l->cred) < 0 ||
        member(btf, "task_struct", "real_cred", 8, BTF_KIND_PTR, &l->real_cred) < 0 ||
        member(btf, "task_struct", "thread_pid", 8, BTF_KIND_PTR, &l->thread_pid) < 0 ||
        member(btf, "list_head", "next", 8, BTF_KIND_PTR, &l->next) < 0 ||
        member(btf, "list_head", "prev", 8, BTF_KIND_PTR, &l->previous) < 0 ||
        member(btf, "pid", "level", 4, BTF_KIND_INT, &l->pid_level) < 0 ||
        eph_btf_member(btf, "pid", "numbers", &l->pid_numbers) < 0 ||
        l->pid_numbers.kind != BTF_KIND_ARRAY || l->pid_numbers.element_size != l->upid_size ||
        member(btf, "upid", "nr", 4, BTF_KIND_INT, &l->upid_number) < 0 ||
        member(btf, "upid", "ns", 8, BTF_KIND_PTR, &l->upid_namespace) < 0 ||
        member(btf, "pid_namespace", "ns.inum", 4, BTF_KIND_INT, &l->namespace_inode) < 0) return -ENOTSUP;
    if (l->next.offset + 8 > l->tasks.size || l->previous.offset + 8 > l->tasks.size) return -EINVAL;
    return 0;
}

static int read_task(const task_snapshot_t *s, uint64_t address, task_record_t *record) {
    const task_layout_t *l = &s->layout;
    uint64_t value, pid_object, level, ns;
    memset(record, 0, sizeof(*record));
    if (!kernel_pointer(address)) return -ENOTSUP;
    record->address = address;
    if (read_value(&s->memory, address, &l->pid, &value) < 0 || value > INT32_MAX) return -EINVAL;
    record->pid = (uint32_t)value;
    if (read_value(&s->memory, address, &l->tgid, &value) < 0 || value > INT32_MAX) return -EINVAL;
    record->tgid = (uint32_t)value;
    if (read_value(&s->memory, address, &l->start, &record->start) < 0 ||
        read_value(&s->memory, address, &l->exit_state, &value) < 0) return -EFAULT;
    record->exit_state = (uint32_t)value;
    if (read_value(&s->memory, address, &l->cred, &record->cred) < 0 ||
        read_value(&s->memory, address, &l->real_cred, &record->real_cred) < 0 ||
        read_value(&s->memory, address, &l->thread_pid, &pid_object) < 0 || !kernel_pointer(pid_object) ||
        read_value(&s->memory, pid_object, &l->pid_level, &level) < 0 || level > 32 ||
        (l->pid_numbers.element_count > 1 && level >= l->pid_numbers.element_count)) return -EFAULT;
    if (l->pid_numbers.offset > UINT64_MAX - pid_object) return -EOVERFLOW;
    if (read_value(&s->memory, pid_object + l->pid_numbers.offset, &l->upid_number, &value) < 0) return -EFAULT;
    if (value != record->pid) return -EUCLEAN;
    uint64_t number_offset = l->pid_numbers.offset + level * l->upid_size;
    if (number_offset > UINT64_MAX - pid_object) return -EOVERFLOW;
    if (read_value(&s->memory, pid_object + number_offset, &l->upid_namespace, &ns) < 0 ||
        !kernel_pointer(ns) || read_value(&s->memory, ns, &l->namespace_inode, &record->namespace_inode) < 0 ||
        !record->namespace_inode) return -EFAULT;
    return 0;
}

static void snapshot_close(task_snapshot_t *snapshot) {
    eph_kmem_close(&snapshot->memory);
    eph_btf_close(snapshot->btf);
    free(snapshot->tasks);
}

static int snapshot_open(const eph_ctx_t *ctx, task_snapshot_t *snapshot,
                         eph_report_t *report, eph_detector_result_t *result, const char *detector) {
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->memory.fd = -1;
    if (!ctx->memdump_path[0] || !ctx->btf_path[0] || !ctx->kallsyms.loaded || ctx->kallsyms.addrs_restricted) {
        eph_fmt(result->status_note, sizeof(result->status_note), "offline memory, matching BTF, and saved symbol addresses required");
        return -ENOTSUP;
    }
    if (eph_btf_open(&snapshot->btf, ctx->btf_path) < 0 || load_layout(snapshot->btf, &snapshot->layout) < 0 ||
        eph_kmem_open(&snapshot->memory, ctx->memdump_path, ctx->page_table_root ? NULL : &ctx->kallsyms) < 0) {
        eph_fmt(result->status_note, sizeof(result->status_note), "snapshot or supported typed task layout unavailable");
        return -ENOTSUP;
    }
    if (ctx->page_table_root && ((ctx->page_table_root & 4095) || ctx->page_table_root >= (1ULL << 52))) return -EINVAL;
    eph_kmem_set_page_table_root(&snapshot->memory, ctx->page_table_root);
    if (snapshot->memory.machine != EM_X86_64) return -ENOTSUP;
    uint64_t root = 0;
    if (!eph_kallsyms_find(&ctx->kallsyms, "init_task", &root) || !kernel_pointer(root)) return -ENOTSUP;
    snapshot->tasks = calloc(MAX_TASKS, sizeof(*snapshot->tasks));
    uint64_t *visited = calloc(VISITED_SLOTS, sizeof(*visited));
    if (!snapshot->tasks || !visited) { free(visited); return -ENOMEM; }
    uint64_t address = root;
    int rc = 0;
    for (;;) {
        if (snapshot->count == MAX_TASKS) { rc = -E2BIG; break; }
        size_t slot = (size_t)(((address >> 4) ^ (address >> 23)) & (VISITED_SLOTS - 1));
        while (visited[slot] && visited[slot] != address) slot = (slot + 1) & (VISITED_SLOTS - 1);
        if (visited[slot]) { rc = -EINVAL; break; }
        visited[slot] = address;
        int task_rc = read_task(snapshot, address, &snapshot->tasks[snapshot->count]);
        if (task_rc < 0) {
            if (task_rc == -EUCLEAN) {
                eph_report_add_finding(report, detector, EPH_ENGINE_OUT_OF_BAND, "T14", EPH_SEV_HIGH,
                    "Task and PID object identities disagree", "task_struct.pid/thread_pid.numbers[0].nr",
                    "The task's initial-namespace PID disagrees with its referenced typed PID object. Validate acquisition coherence and kernel metadata.");
            }
            rc = task_rc;
            break;
        }
        snapshot->count++;
        uint64_t next, previous, back, forward;
        const task_layout_t *l = &snapshot->layout;
        uint64_t node = address + l->tasks.offset;
        if (node < address || read_value(&snapshot->memory, node, &l->next, &next) < 0 ||
            read_value(&snapshot->memory, node, &l->previous, &previous) < 0 ||
            !kernel_pointer(next) || !kernel_pointer(previous) || next < l->tasks.offset ||
            read_value(&snapshot->memory, next, &l->previous, &back) < 0 ||
            read_value(&snapshot->memory, previous, &l->next, &forward) < 0) { rc = -EFAULT; break; }
        if (back != node || forward != node) {
            char artifact[128];
            eph_fmt(artifact, sizeof(artifact), "task=0x%llx pid=%u", (unsigned long long)address, snapshot->tasks[snapshot->count - 1].pid);
            eph_report_add_finding(report, detector, EPH_ENGINE_OUT_OF_BAND, "T14", EPH_SEV_HIGH,
                "Kernel task list links are inconsistent", artifact,
                "Typed next/previous relationships disagree in the supplied snapshot. Corruption or a torn acquisition can also cause this result.");
            rc = -EINVAL;
            break;
        }
        address = next - l->tasks.offset;
        if (address == root) { snapshot->graph_complete = true; break; }
    }
    free(visited);
    if (!rc) {
        qsort(snapshot->tasks, snapshot->count, sizeof(*snapshot->tasks), compare_identity);
        for (size_t i = 1; i < snapshot->count; i++) {
            if (snapshot->tasks[i - 1].pid == snapshot->tasks[i].pid) {
                eph_report_add_finding(report, detector, EPH_ENGINE_OUT_OF_BAND, "T14", EPH_SEV_HIGH,
                    "Kernel process list contains duplicate initial-namespace PIDs", "task_struct.pid",
                    "Distinct typed process-list objects claim the same PID. Verify snapshot coherence and matching kernel metadata.");
                rc = -EINVAL;
                snapshot->graph_complete = false;
                break;
            }
        }
    }
    if (rc < 0) eph_fmt(result->status_note, sizeof(result->status_note),
        "task graph incomplete after %zu objects; supported scope is coherent x86-64 process-leader snapshots", snapshot->count);
    return rc;
}

typedef struct {
    task_record_t *rows;
    size_t count;
    char acquisition[128];
    bool external;
} inventory_t;

static int unsigned_token(const char *token, int base, uint64_t *value) {
    if (!token || !*token || *token == '-' || *token == '+') return -EINVAL;
    char *end;
    errno = 0;
    unsigned long long parsed = strtoull(token, &end, base);
    if (errno || *end) return -EINVAL;
    *value = parsed;
    return 0;
}

static int load_inventory(const char *path, inventory_t *inventory) {
    memset(inventory, 0, sizeof(*inventory));
    char *raw = NULL;
    size_t raw_size = 0;
    int rc = eph_raw_read_file(path, &raw, &raw_size);
    if (rc < 0) return rc;
    if (memchr(raw, 0, raw_size)) { free(raw); return -EINVAL; }
    char *save = NULL;
    char *line = strtok_r(raw, "\n", &save);
    if (!line || strcmp(line, "EPH_TASK_INVENTORY_V1")) { free(raw); return -EINVAL; }
    bool scope = false, source = false;
    inventory->rows = calloc(MAX_TASKS, sizeof(*inventory->rows));
    if (!inventory->rows) { free(raw); return -ENOMEM; }
    while ((line = strtok_r(NULL, "\n", &save))) {
        if (!strncmp(line, "acquisition_id=", 15)) {
            const char *value = line + 15;
            if (inventory->acquisition[0] || !*value || strlen(value) >= sizeof(inventory->acquisition) || strpbrk(value, " \t\r")) { rc = -EINVAL; break; }
            eph_fmt(inventory->acquisition, sizeof(inventory->acquisition), "%s", value);
        } else if (!strcmp(line, "scope=process_leaders")) {
            if (scope) { rc = -EINVAL; break; }
            scope = true;
        } else if (!strcmp(line, "source=external_snapshot") || !strcmp(line, "source=host_observation")) {
            if (source) { rc = -EINVAL; break; }
            source = true;
            inventory->external = !strcmp(line, "source=external_snapshot");
        } else {
            task_record_t record = {0};
            char *parts[7] = {0}, *parts_save = NULL;
            size_t n = 0;
            for (char *part = strtok_r(line, " \t", &parts_save); part && n < 7; part = strtok_r(NULL, " \t", &parts_save)) parts[n++] = part;
            uint64_t pid = 0, tgid = 0;
            if (inventory->count == MAX_TASKS || n != 6 || strcmp(parts[0], "process") ||
                unsigned_token(parts[1], 10, &pid) < 0 || unsigned_token(parts[2], 10, &tgid) < 0 ||
                unsigned_token(parts[3], 10, &record.start) < 0 || unsigned_token(parts[4], 10, &record.namespace_inode) < 0 ||
                unsigned_token(parts[5], 16, &record.address) < 0 || !pid || pid > INT32_MAX || pid != tgid ||
                !record.namespace_inode || !kernel_pointer(record.address)) { rc = -EINVAL; break; }
            record.pid = (uint32_t)pid;
            record.tgid = (uint32_t)tgid;
            inventory->rows[inventory->count++] = record;
        }
    }
    if (!inventory->acquisition[0] || !scope || !source || !inventory->count) rc = -EINVAL;
    free(raw);
    if (!rc) {
        qsort(inventory->rows, inventory->count, sizeof(*inventory->rows), compare_identity);
        for (size_t i = 1; i < inventory->count; i++) if (inventory->rows[i - 1].pid == inventory->rows[i].pid) { rc = -EINVAL; break; }
    }
    if (rc < 0) { free(inventory->rows); inventory->rows = NULL; inventory->count = 0; }
    return rc;
}

static bool same_identity(const task_record_t *a, const task_record_t *b) {
    return a->pid == b->pid && a->tgid == b->tgid && a->start == b->start && a->namespace_inode == b->namespace_inode;
}

static bool offline_request(const eph_ctx_t *ctx, eph_detector_result_t *result) {
    eph_fmt(result->source, sizeof(result->source), "%s", ctx->memdump_path[0] ? ctx->memdump_path : "no offline acquisition");
    eph_fmt(result->verification, sizeof(result->verification), "unverified_acquisition");
    eph_fmt(result->coverage, sizeof(result->coverage),
        "Typed x86-64 offline structural checks. Acquisition/BTF provenance is caller-supplied. Process-leader scope excludes a full thread census and allocator carving.");
    if (!ctx->memdump_path[0] && !ctx->detector_filter[0] && !ctx->task_inventory_path[0]) {
        result->status = EPH_STATUS_SKIPPED;
        eph_fmt(result->status_note, sizeof(result->status_note), "offline-only detector not requested; supply a coherent memory acquisition and matching metadata");
        return false;
    }
    return true;
}

static int run_task_consistency(const eph_ctx_t *ctx, eph_report_t *report, eph_detector_result_t *result) {
    if (!offline_request(ctx, result)) return 0;
    task_snapshot_t snapshot;
    int rc = snapshot_open(ctx, &snapshot, report, result, "dkom_task_consistency");
    if (rc < 0) { result->status = EPH_STATUS_DEGRADED; snapshot_close(&snapshot); return 0; }
    if (!ctx->task_inventory_path[0]) {
        result->status = EPH_STATUS_DEGRADED;
        eph_fmt(result->status_note, sizeof(result->status_note),
            "validated %zu task objects; independent process-leader inventory and matching acquisition ID required for cross-view comparison", snapshot.count);
        snapshot_close(&snapshot);
        return 0;
    }
    inventory_t inventory;
    rc = load_inventory(ctx->task_inventory_path, &inventory);
    if (rc < 0 || !ctx->acquisition_id[0] || strcmp(ctx->acquisition_id, inventory.acquisition)) {
        result->status = EPH_STATUS_DEGRADED;
        eph_fmt(result->status_note, sizeof(result->status_note), "inventory malformed or acquisition ID missing/mismatched; no cross-acquisition comparison performed");
        if (rc >= 0) free(inventory.rows);
        snapshot_close(&snapshot);
        return 0;
    }
    size_t comparisons = 0, differences = 0;
    for (size_t i = 0; i < inventory.count; i++) {
        const task_record_t *row = &inventory.rows[i];
        const task_record_t *listed = bsearch(row, snapshot.tasks, snapshot.count, sizeof(*snapshot.tasks), compare_identity);
        comparisons++;
        if (listed && listed->address == row->address && !listed->exit_state && listed->pid == listed->tgid) continue;
        task_record_t observed;
        bool confirmed = read_task(&snapshot, row->address, &observed) == 0 && same_identity(row, &observed) && !observed.exit_state;
        char artifact[256];
        eph_fmt(artifact, sizeof(artifact), "pid=%u start_boottime_ns=%llu pid_ns=%llu task=0x%llx",
            row->pid, (unsigned long long)row->start, (unsigned long long)row->namespace_inode, (unsigned long long)row->address);
        eph_report_add_finding(report, "dkom_task_consistency", EPH_ENGINE_OUT_OF_BAND, "T14",
            confirmed ? EPH_SEV_MEDIUM : EPH_SEV_INFO,
            confirmed ? "Task object corroborates a process inventory disagreement" : "Process inventory identity could not be corroborated in snapshot",
            artifact, "Inventory source labels and acquisition IDs are caller assertions, not authentication. PID reuse, exits, incomplete capture, and acquisition timing require review.");
        if (!confirmed) result->status = EPH_STATUS_DEGRADED;
        differences++;
    }
    for (size_t i = 0; i < snapshot.count; i++) {
        const task_record_t *task = &snapshot.tasks[i];
        if (!task->pid || task->pid != task->tgid || task->exit_state) continue;
        if (bsearch(task, inventory.rows, inventory.count, sizeof(*inventory.rows), compare_identity)) continue;
        char artifact[192];
        eph_fmt(artifact, sizeof(artifact), "pid=%u start_boottime_ns=%llu pid_ns=%llu", task->pid,
            (unsigned long long)task->start, (unsigned long long)task->namespace_inode);
        eph_report_add_finding(report, "dkom_task_consistency", EPH_ENGINE_OUT_OF_BAND, "T14", EPH_SEV_MEDIUM,
            "Snapshot process leader is absent from supplied inventory", artifact,
            "An inventory discrepancy is an observation. Verify collector coverage, PID namespace, acquisition timing, and identity provenance.");
        differences++;
    }
    eph_fmt(result->status_note, sizeof(result->status_note),
        "task_objects=%zu inventory_leaders=%zu comparisons=%zu differences=%zu; source=%s (unverified); thread census unsupported",
        snapshot.count, inventory.count, comparisons, differences, inventory.external ? "external_snapshot" : "host_observation");
    free(inventory.rows);
    snapshot_close(&snapshot);
    return 0;
}

static int run_credential_integrity(const eph_ctx_t *ctx, eph_report_t *report, eph_detector_result_t *result) {
    if (!offline_request(ctx, result)) return 0;
    task_snapshot_t snapshot;
    int rc = snapshot_open(ctx, &snapshot, report, result, "dkom_credential_integrity");
    if (rc < 0) { result->status = EPH_STATUS_DEGRADED; snapshot_close(&snapshot); return 0; }
    task_layout_t *l = &snapshot.layout;
    if (eph_btf_member(snapshot.btf, "cred", "usage.counter", &l->cred_usage) < 0 ||
        l->cred_usage.kind != BTF_KIND_INT || (l->cred_usage.size != 4 && l->cred_usage.size != 8) ||
        member(snapshot.btf, "cred", "user_ns", 8, BTF_KIND_PTR, &l->cred_user_namespace) < 0 ||
        member(snapshot.btf, "user_namespace", "ns.inum", 4, BTF_KIND_INT, &l->cred_namespace_inode) < 0 ||
        member(snapshot.btf, "cred", "uid.val", 4, BTF_KIND_INT, &l->cred_uid) < 0 ||
        member(snapshot.btf, "cred", "gid.val", 4, BTF_KIND_INT, &l->cred_gid) < 0) {
        result->status = EPH_STATUS_DEGRADED;
        eph_fmt(result->status_note, sizeof(result->status_note), "supported typed credential layout unavailable");
        snapshot_close(&snapshot);
        return 0;
    }
    size_t checked = 0, unreadable = 0;
    for (size_t i = 0; i < snapshot.count; i++) {
        const task_record_t *task = &snapshot.tasks[i];
        if (task->exit_state) continue;
        uint64_t pointers[2] = { task->cred, task->real_cred };
        for (size_t j = 0; j < 2; j++) {
            if (j && pointers[j] == pointers[0]) continue;
            uint64_t usage, user_namespace, namespace_inode, uid, gid;
            if (!kernel_pointer(pointers[j]) || read_value(&snapshot.memory, pointers[j], &l->cred_usage, &usage) < 0 ||
                read_value(&snapshot.memory, pointers[j], &l->cred_user_namespace, &user_namespace) < 0 ||
                read_value(&snapshot.memory, pointers[j], &l->cred_uid, &uid) < 0 ||
                read_value(&snapshot.memory, pointers[j], &l->cred_gid, &gid) < 0 || !kernel_pointer(user_namespace) ||
                read_value(&snapshot.memory, user_namespace, &l->cred_namespace_inode, &namespace_inode) < 0 || !namespace_inode) { unreadable++; continue; }
            checked++;
            if (usage && uid != UINT32_MAX && gid != UINT32_MAX) continue;
            char artifact[192];
            eph_fmt(artifact, sizeof(artifact), "pid=%u cred=0x%llx usage=%llu uid=%llu gid=%llu", task->pid,
                (unsigned long long)pointers[j], (unsigned long long)usage, (unsigned long long)uid, (unsigned long long)gid);
            eph_report_add_finding(report, "dkom_credential_integrity", EPH_ENGINE_OUT_OF_BAND, "T14",
                !usage ? EPH_SEV_HIGH : EPH_SEV_MEDIUM,
                !usage ? "Task references a credential object with zero usage" : "Credential contains an invalid identity sentinel", artifact,
                "Structural snapshot inconsistency requires capture-coherence and kernel-layout verification. Root UID, shared credentials, and temporary cred/real_cred differences are legitimate and are not classified as malicious.");
        }
    }
    if (!checked || unreadable) result->status = EPH_STATUS_DEGRADED;
    eph_fmt(result->status_note, sizeof(result->status_note), "task_objects=%zu credential_objects_checked=%zu unreadable=%zu; structural checks only, no authorization verdict", snapshot.count, checked, unreadable);
    snapshot_close(&snapshot);
    return 0;
}

static int run_module_integrity(const eph_ctx_t *ctx, eph_report_t *report, eph_detector_result_t *result) {
    if (!offline_request(ctx, result)) return 0;
    eph_fmt(result->coverage, sizeof(result->coverage),
        "Typed offline module-list relationships and bounded names only. Disconnected/unregistered objects and authorization require independent evidence.");
    eph_kmem_t memory = { .fd = -1 };
    eph_btf_t *btf = NULL;
    eph_btf_field_t list, name, next, previous;
    uint64_t root = 0;
    uint64_t *visited = NULL;
    size_t count = 0;
    int rc = -ENOTSUP;
    if (!ctx->memdump_path[0] || !ctx->btf_path[0] ||
        !eph_kallsyms_find(&ctx->kallsyms, "modules", &root) || !kernel_pointer(root) ||
        eph_btf_open(&btf, ctx->btf_path) < 0 ||
        eph_btf_member(btf, "module", "list", &list) < 0 || list.kind != BTF_KIND_STRUCT ||
        eph_btf_member(btf, "module", "name", &name) < 0 || name.kind != BTF_KIND_ARRAY ||
        name.element_size != 1 || !name.element_count || name.element_count > 256 ||
        member(btf, "list_head", "next", 8, BTF_KIND_PTR, &next) < 0 ||
        member(btf, "list_head", "prev", 8, BTF_KIND_PTR, &previous) < 0 ||
        next.offset + 8 > list.size || previous.offset + 8 > list.size ||
        eph_kmem_open(&memory, ctx->memdump_path, ctx->page_table_root ? NULL : &ctx->kallsyms) < 0) goto done;
    if (ctx->page_table_root && ((ctx->page_table_root & 4095) || ctx->page_table_root >= (1ULL << 52))) goto done;
    eph_kmem_set_page_table_root(&memory, ctx->page_table_root);
    if (memory.machine != EM_X86_64) goto done;
    visited = calloc(VISITED_SLOTS, sizeof(*visited));
    if (!visited) { rc = -ENOMEM; goto done; }
    uint64_t node = root;
    for (;;) {
        uint64_t following, preceding, back, forward;
        if (count == MAX_TASKS || read_value(&memory, node, &next, &following) < 0 ||
            read_value(&memory, node, &previous, &preceding) < 0 || !kernel_pointer(following) || !kernel_pointer(preceding) ||
            read_value(&memory, following, &previous, &back) < 0 || read_value(&memory, preceding, &next, &forward) < 0) { rc = -EFAULT; break; }
        if (back != node || forward != node) {
            eph_report_add_finding(report, "dkom_module_integrity", EPH_ENGINE_OUT_OF_BAND, "T14", EPH_SEV_HIGH,
                "Kernel module list links are inconsistent", "modules/list_head",
                "Typed reciprocal relationships disagree. Validate acquisition coherence, module lifecycle state, and kernel metadata before attributing corruption.");
            rc = -EINVAL;
            break;
        }
        if (following == root) { rc = 0; break; }
        if (following < list.offset) { rc = -EFAULT; break; }
        size_t slot = (size_t)(((following >> 4) ^ (following >> 23)) & (VISITED_SLOTS - 1));
        while (visited[slot] && visited[slot] != following) slot = (slot + 1) & (VISITED_SLOTS - 1);
        if (visited[slot]) { rc = -EINVAL; break; }
        visited[slot] = following;
        uint64_t address = following - list.offset;
        if (!kernel_pointer(address)) { rc = -EFAULT; break; }
        if (name.offset > UINT64_MAX - address) { rc = -EOVERFLOW; break; }
        char module_name[257] = {0};
        if (eph_kmem_read_vaddr(&memory, address + name.offset, module_name, name.size) < 0) { rc = -EFAULT; break; }
        if (!memchr(module_name, 0, name.size)) {
            eph_report_add_finding(report, "dkom_module_integrity", EPH_ENGINE_OUT_OF_BAND, "T14", EPH_SEV_HIGH,
                "Kernel module name exceeds its typed object bounds", "module.name",
                "The snapshot lacks the required terminator within the BTF-defined name field. Corrupt capture or mismatched type metadata can also produce this inconsistency.");
            rc = -EINVAL;
            break;
        }
        count++;
        node = following;
    }
done:
    if (rc < 0) result->status = EPH_STATUS_DEGRADED;
    eph_fmt(result->status_note, sizeof(result->status_note),
        "module_objects=%zu list_root=%s; typed module graph %s; no allocator-object census or trust verdict",
        count, root ? "resolved" : "unavailable", rc < 0 ? "incomplete" : "validated");
    free(visited);
    eph_btf_close(btf);
    eph_kmem_close(&memory);
    return 0;
}

static const eph_detector_t detectors[] = {
    { .id = "dkom_module_integrity", .name = "Offline module structural integrity", .description = "Typed module list reciprocity and bounded object-name validation", .engine = EPH_ENGINE_OUT_OF_BAND, .techniques = "T14", .needs_root = false, .run = run_module_integrity },
    { .id = "dkom_task_consistency", .name = "Offline task object consistency", .description = "Typed task graph and acquisition-bound process-leader inventory comparison", .engine = EPH_ENGINE_OUT_OF_BAND, .techniques = "T14", .needs_root = false, .run = run_task_consistency },
    { .id = "dkom_credential_integrity", .name = "Offline credential structural integrity", .description = "Validates referenced credential objects without equating root identity with compromise", .engine = EPH_ENGINE_OUT_OF_BAND, .techniques = "T14", .needs_root = false, .run = run_credential_integrity },
};

const eph_detector_t *eph_dkom_detectors(size_t *count) {
    if (count) *count = sizeof(detectors) / sizeof(detectors[0]);
    return detectors;
}
