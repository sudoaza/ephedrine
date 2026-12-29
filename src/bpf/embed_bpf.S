.section .rodata
.balign 8
.global eph_sensor_bpf_start
.global eph_sensor_bpf_end

eph_sensor_bpf_start:
#ifndef EPH_BPF_OBJECT
#define EPH_BPF_OBJECT "build/sensor.bpf.o"
#endif
.incbin EPH_BPF_OBJECT
eph_sensor_bpf_end:

.section .note.GNU-stack,"",@progbits
