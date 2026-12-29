#!/usr/bin/bash
# Ephedrine validation VM init (PID 1). Lab-only, disposable guest.
# Exercises selected mechanisms in data/rootkits.yaml with benign fixtures.
# The host validator checks complete structured reports and fixture evidence.
export PATH=/usr/bin:/bin

mark() { echo "@@@ $*"; }
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /tmp
mkdir -p /sys/kernel/debug /sys/kernel/tracing
mount -t debugfs debugfs /sys/kernel/debug
mount -t tracefs tracefs /sys/kernel/tracing
mkdir -p /etc/udev/rules.d /etc/modprobe.d /etc/audit/rules.d
# Avoid informational missing-configuration findings in both verbose scans.
# This file is a configuration fixture, not evidence of effective audit policy.
printf '%s\n' '-a always,exit -S kill,init_module,finit_module,bpf,io_uring_enter' > /etc/audit/rules.d/lab.rules

scan() {
	local label=$1
	shift
	mark "SCAN $label BEGIN"
	/opt/ephedrine/ephedrine --json --verbose --profile core "$@" > "/tmp/scan-$label.json" 2> "/tmp/scan-$label.err"
	echo "exit=$?"
	mark "REPORT $label BEGIN"
	cat "/tmp/scan-$label.json"
	mark "REPORT $label END"
	cat "/tmp/scan-$label.err"
	mark "SCAN $label END"
}

plant() {
	mark "PLANT BEGIN"
	# Azazel / Jynx2 class (T9): global + per-process LD_PRELOAD
	cp /opt/lab/evil.so /tmp/evil.so
	echo /tmp/evil.so > /etc/ld.so.preload
	LD_PRELOAD=/tmp/evil.so sleep 600 &
	# Reptile class (T11): udev rule, modprobe install hook, staged .ko
	echo 'ACTION=="add", RUN+="/bin/sh /tmp/stage.sh"' > /etc/udev/rules.d/99-eph.rules
	echo 'install eph_evil /bin/sh -c "insmod /tmp/rk.ko"' > /etc/modprobe.d/eph.conf
	cp /opt/eph_testhide.ko /tmp/rk.ko
	# TripleCross / Boopkit class (T8): unnamed hook-capable eBPF program
	/opt/lab/eph_fixture_user ebpf &
	# RingReaper / Curing class (T10): active anon_inode:[io_uring] fd
	/opt/lab/eph_fixture_user iouring &
	sleep 1
	mark "PLANT END"
}

load_fixture() {
	mark "FIXTURE BEGIN"
	insmod /opt/eph_testhide.ko
	echo "insmod_rc=$?"
	if [[ $(< /proc/modules) == *eph_testhide* ]]; then echo "VERIFY proc_modules=VISIBLE"; else echo "VERIFY proc_modules=HIDDEN"; fi
	if [ -d /sys/module/eph_testhide ]; then echo "VERIFY sysfs=PRESENT"; else echo "VERIFY sysfs=ABSENT"; fi
	echo "VERIFY taint=$(< /proc/sys/kernel/tainted)"
	local ef kp
	ef=$(< /sys/kernel/tracing/enabled_functions)
	if [[ $ef == *tcp4_seq_show* ]]; then echo "VERIFY ftrace_tcp4_seq_show=ATTACHED"; else echo "VERIFY ftrace_tcp4_seq_show=MISSING"; fi
	kp=$(< /sys/kernel/debug/kprobes/list)
	if [[ $kp == *vfs_read* ]]; then echo "VERIFY kprobe_vfs_read=ATTACHED"; else echo "VERIFY kprobe_vfs_read=MISSING"; fi
	mark "FIXTURE END"
}

watch_test() {
	mark "WATCH BEGIN"
	/opt/ephedrine/ephedrine --json --watch 8 > /tmp/watch.log 2> /tmp/watch.err &
	local wpid=$!
	local ready=0
	for ((i=0; i<40; i++)); do
		if [[ $(< /tmp/watch.err) == *'Monitoring'* ]]; then ready=1; break; fi
		kill -0 "$wpid" 2>/dev/null || break
		sleep 0.1
	done
	echo "watch_ready=$ready"
	# Diamorphine control signals (T1/T12/T13)
	kill -63 99999 2>/dev/null
	kill -64 99999 2>/dev/null
	kill -31 99998 2>/dev/null
	# KoviD control signal (T13: SIGCONT to pid 666)
	kill -CONT 666 2>/dev/null
	# Module load (T1)
	insmod /opt/eph_testhide.ko 2>/dev/null
	# RingReaper bulk io_uring_enter (T10)
	/opt/lab/eph_fixture_user iouring enter 2>/dev/null
	wait "$wpid"
	echo "watch_rc=$?"
	mark "EVENTS BEGIN"
	cat /tmp/watch.log
	mark "EVENTS END"
	cat /tmp/watch.err
	mark "WATCH END"
}

mark "BOOT OK kernel=$(< /proc/sys/kernel/osrelease)"
scan clean
plant
load_fixture
scan planted
watch_test
mark "DONE"
echo s > /proc/sysrq-trigger
echo o > /proc/sysrq-trigger
sleep 60
