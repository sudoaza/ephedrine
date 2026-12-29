/* Test link fixture only. Production builds always embed sensor.bpf.o. */
.section .rodata
.global eph_sensor_bpf_start
.global eph_sensor_bpf_end
eph_sensor_bpf_start:
.byte 0
eph_sensor_bpf_end:
.section .note.GNU-stack,"",@progbits
