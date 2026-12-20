#!/usr/bin/bash
# Ephedrine validation VM init (PID 1). Lab-only, disposable guest.
# Covers minimal benign examples of each known rootkit class in data/rootkits.yaml
# and explicitly asserts that expected detectors fire (PASS/FAIL).
export PATH=/usr/bin:/bin

mark() { echo "@@@ $*"; }
PASS=0
FAIL=0

assert_match() {
	local label=$1 file=$2 pattern=$3
	if [[ $(< "$file") == *"$pattern"* ]]; then
		echo "ASSERT PASS: $label"
		PASS=$((PASS + 1))
	else
		echo "ASSERT FAIL: $label (missing: $pattern)"
		FAIL=$((FAIL + 1))
	fi
}

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /tmp
mkdir -p /sys/kernel/debug /sys/kernel/tracing
mount -t debugfs debugfs /sys/kernel/debug
mount -t tracefs tracefs /sys/kernel/tracing
mkdir -p /etc/udev/rules.d /etc/modprobe.d /etc/audit/rules.d

scan() {
	local label=$1
	shift
	mark "SCAN $label BEGIN"
	/opt/ephedrine/ephedrine --json "$@" > "/tmp/scan-$label.json" 2>&1
	echo "exit=$?"
	cat "/tmp/scan-$label.json"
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
	/opt/ephedrine/ephedrine --watch 6 > /tmp/watch.log 2>&1 &
	local wpid=$!
	sleep 2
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
	cat /tmp/watch.log
	mark "WATCH END"
}

check_assertions() {
	mark "ASSERTIONS BEGIN"
	# Clean baseline: zero findings
	if [[ $(< /tmp/scan-clean.json) != *'"detector":'* ]]; then
		echo "ASSERT PASS: clean: 0 findings"
		PASS=$((PASS + 1))
	else
		echo "ASSERT FAIL: clean: 0 findings (unexpected finding in clean scan)"
		FAIL=$((FAIL + 1))
	fi
	# Diamorphine class: T1 hidden LKM + T7 kprobe + watch signals/module_load
	assert_match "Diamorphine T1 (cv_proc_sysfs_modules)" /tmp/scan-planted.json '"detector": "cv_proc_sysfs_modules"'
	assert_match "Diamorphine T7 (ki_ftrace_kprobes_taint kprobe)" /tmp/scan-planted.json '"technique": "T7"'
	assert_match "Diamorphine T12/T13 (--watch KILL_SIGNAL)" /tmp/watch.log 'KILL_SIGNAL'
	assert_match "Diamorphine T1 (--watch MODULE_LOAD)" /tmp/watch.log 'MODULE_LOAD'
	# KoviD / PUMAKIT class: T6 ftrace + T6 OOB prologue + T12 kthread + SIGCONT 666
	assert_match "KoviD/PUMAKIT T6 (ki_ftrace_kprobes_taint ftrace)" /tmp/scan-planted.json '"detector": "ki_ftrace_kprobes_taint", "engine": "kernel_integrity", "technique": "T6"'
	assert_match "KoviD/PUMAKIT T6 (oob_dispatcher_prologues)" /tmp/scan-planted.json '"detector": "oob_dispatcher_prologues"'
	assert_match "KoviD/PUMAKIT T13 (--watch SIGCONT 666)" /tmp/watch.log 'arg0=666'
	# Reptile class: T11 persistence + T12 kthread lineage
	assert_match "Reptile T11 (pe_loader_paths)" /tmp/scan-planted.json '"detector": "pe_loader_paths"'
	assert_match "Reptile T12 (bh_kthread_lineage)" /tmp/scan-planted.json '"detector": "bh_kthread_lineage"'
	# TripleCross / Boopkit class: T8 unnamed eBPF program
	assert_match "TripleCross/Boopkit T8 (ki_ebpf_inventory)" /tmp/scan-planted.json '"detector": "ki_ebpf_inventory", "engine": "kernel_integrity", "technique": "T8"'
	# Azazel / Jynx2 class: T9 LD_PRELOAD
	assert_match "Azazel/Jynx2 T9 (pe_ld_preload)" /tmp/scan-planted.json '"detector": "pe_ld_preload"'
	# RingReaper / Curing class: T10 io_uring fd + bulk io_uring_enter
	assert_match "RingReaper T10 (bh_audit_iouring_dmesg fd)" /tmp/scan-planted.json '"detector": "bh_audit_iouring_dmesg", "engine": "behavioral", "technique": "T10"'
	assert_match "RingReaper T10 (--watch IO_URING_BULK)" /tmp/watch.log 'IO_URING_BULK'
	echo "SUMMARY pass=$PASS fail=$FAIL"
	mark "ASSERTIONS END"
}

mark "BOOT OK kernel=$(< /proc/sys/kernel/osrelease)"
scan clean
plant
load_fixture
scan planted --verbose
watch_test
check_assertions
mark "DONE"
echo s > /proc/sysrq-trigger
echo o > /proc/sysrq-trigger
sleep 60
