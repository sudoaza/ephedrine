#ifndef EPH_EVENTS_H
#define EPH_EVENTS_H

#ifdef __BPF__
typedef unsigned char      eph_u8;
typedef unsigned int       eph_u32;
typedef unsigned long long eph_u64;
typedef int                eph_s32;
#else
#include <stdint.h>
typedef uint8_t  eph_u8;
typedef uint32_t eph_u32;
typedef uint64_t eph_u64;
typedef int32_t  eph_s32;
#endif

#define EPH_COMM_LEN 16

enum eph_bpf_event_type {
    EPH_EVT_KILL_SIGNAL   = 1, /* T12/T13: unusual kill signal (31, 63, 64, 32-64) */
    EPH_EVT_MODULE_LOAD   = 2, /* T1: init_module / finit_module                   */
    EPH_EVT_BPF_SYSCALL   = 3, /* T8: bpf() program/map/link operations            */
    EPH_EVT_IO_URING_BULK = 4, /* T10: io_uring_enter with large to_submit batch   */
};

struct eph_bpf_event {
    eph_u64 ts_ns;
    eph_u32 pid;
    eph_u32 tgid;
    eph_u32 uid;
    eph_u32 type;
    eph_s32 arg0;
    eph_s32 arg1;
    char    comm[EPH_COMM_LEN];
};

#endif /* EPH_EVENTS_H */
