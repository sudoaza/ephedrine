#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "eph_events.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/*
 * Stable Linux syscall tracepoint entry layouts (64-bit).
 * Avoids requiring generated vmlinux.h while respecting verifier bounds.
 */
struct eph_tp_sys_enter_2 {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            syscall_nr;
    int            _pad;
    unsigned long  args[2];
};

struct eph_tp_sys_enter_3 {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            syscall_nr;
    int            _pad;
    unsigned long  args[3];
};

struct eph_tp_sys_enter_6 {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            syscall_nr;
    int            _pad;
    unsigned long  args[6];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} eph_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, eph_u32);
    __type(value, eph_u64);
} eph_lost SEC(".maps");

static __always_inline void emit_event(eph_u32 type, eph_s32 arg0, eph_s32 arg1) {
    struct eph_bpf_event *e = bpf_ringbuf_reserve(&eph_events, sizeof(*e), 0);
    if (!e) {
        eph_u32 key = 0;
        eph_u64 *lost = bpf_map_lookup_elem(&eph_lost, &key);
        if (lost) __sync_fetch_and_add(lost, 1);
        return;
    }
    eph_u64 pid_tgid = bpf_get_current_pid_tgid();
    e->ts_ns = bpf_ktime_get_ns();
    e->pid   = (eph_u32)(pid_tgid & 0xffffffffu);
    e->tgid  = (eph_u32)(pid_tgid >> 32);
    e->uid   = (eph_u32)(bpf_get_current_uid_gid() & 0xffffffffu);
    e->type  = type;
    e->arg0  = arg0;
    e->arg1  = arg1;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

/* T12 / T13: Watch kill() for rootkit control signals (31, 63, 64, and 32-64) */
SEC("tp/syscalls/sys_enter_kill")
int handle_sys_enter_kill(struct eph_tp_sys_enter_2 *ctx) {
    eph_s32 target_pid = (eph_s32)ctx->args[0];
    eph_s32 sig        = (eph_s32)ctx->args[1];

    /* Diamorphine: 31 (hide PID), 63 (hide mod), 64 (give_root); KoviD: SIGCONT (18) to 666 */
    if (sig == 31 || (sig >= 32 && sig <= 64) || (sig == 18 && target_pid == 666)) {
        emit_event(EPH_EVT_KILL_SIGNAL, target_pid, sig);
    }
    return 0;
}

/* T1: Watch kernel module loading */
SEC("tp/syscalls/sys_enter_init_module")
int handle_sys_enter_init_module(struct eph_tp_sys_enter_3 *ctx) {
    emit_event(EPH_EVT_MODULE_LOAD, 0, (eph_s32)ctx->args[1]);
    return 0;
}

SEC("tp/syscalls/sys_enter_finit_module")
int handle_sys_enter_finit_module(struct eph_tp_sys_enter_3 *ctx) {
    emit_event(EPH_EVT_MODULE_LOAD, (eph_s32)ctx->args[0], (eph_s32)ctx->args[2]);
    return 0;
}

/* T8: Watch bpf() prog load / attach / link creation */
SEC("tp/syscalls/sys_enter_bpf")
int handle_sys_enter_bpf(struct eph_tp_sys_enter_3 *ctx) {
    eph_s32 cmd = (eph_s32)ctx->args[0];
    if (cmd == BPF_PROG_LOAD || cmd == BPF_PROG_ATTACH || cmd == BPF_LINK_CREATE) {
        emit_event(EPH_EVT_BPF_SYSCALL, cmd, (eph_s32)ctx->args[2]);
    }
    return 0;
}

/* T10: Watch large io_uring_enter submission batches (RingReaper / Curing evasion) */
SEC("tp/syscalls/sys_enter_io_uring_enter")
int handle_sys_enter_io_uring_enter(struct eph_tp_sys_enter_6 *ctx) {
    eph_s32 fd        = (eph_s32)ctx->args[0];
    eph_s32 to_submit = (eph_s32)ctx->args[1];
    if (to_submit >= 16) {
        emit_event(EPH_EVT_IO_URING_BULK, fd, to_submit);
    }
    return 0;
}
