.section .rodata
.balign 8
.global eph_sensor_bpf_start
.global eph_sensor_bpf_end

eph_sensor_bpf_start:
.incbin "build/sensor.bpf.o"
eph_sensor_bpf_end:

.section .note.GNU-stack,"",@progbits
