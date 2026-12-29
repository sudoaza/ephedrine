#!/usr/bin/env python3
"""Validate complete guest output on the host. No guest Python dependency."""
import json
from pathlib import Path
import re
import sys

DETECTORS = {
    'cv_proc_sysfs_modules', 'cv_proc_cgroup_procs', 'cv_libc_vs_syscall_dir',
    'ki_kallsyms_modules', 'ki_ftrace_kprobes_taint', 'ki_ebpf_inventory',
    'pe_ld_preload', 'pe_loader_paths', 'bh_kthread_lineage',
    'bh_audit_iouring_dmesg', 'oob_syscall_table', 'oob_dispatcher_prologues',
    'oob_vfs_ops_integrity',
}


def block(text, start, end):
    starts = list(re.finditer(r'^' + re.escape(start) + r'\r?$', text, re.M))
    ends = list(re.finditer(r'^' + re.escape(end) + r'\r?$', text, re.M))
    if len(starts) != 1 or len(ends) != 1 or starts[0].end() >= ends[0].start():
        raise ValueError(f'Missing, duplicate, or unordered markers for {start}')
    return text[starts[0].end():ends[0].start()].strip()


def validate(text):
    if 'ASSERT FAIL' in text or re.search(r'SUMMARY .*fail=[1-9]', text):
        raise ValueError('Guest reported failed assertions')
    if len(re.findall(r'^@@@ DONE\r?$', text, re.M)) != 1:
        raise ValueError('Guest did not finish')
    for label in ['clean', 'planted']:
        block(text, f'@@@ REPORT {label} BEGIN', f'@@@ REPORT {label} END')
    reports = {}
    for label, code in [('clean', 0), ('planted', 2)]:
        scan = block(text, f'@@@ SCAN {label} BEGIN', f'@@@ SCAN {label} END')
        exits = re.findall(r'^exit=(\d+)\r?$', scan, re.M)
        if exits != [str(code)]:
            raise ValueError(f'{label} scan exit status was not {code}')
        report = json.loads(block(scan, f'@@@ REPORT {label} BEGIN', f'@@@ REPORT {label} END'))
        if report.get('complete') is not True or report.get('exit_code') != code:
            raise ValueError(f'{label} report is incomplete')
        detectors = report['detectors']
        if len(detectors) != len(DETECTORS) or {d['id'] for d in detectors} != DETECTORS:
            raise ValueError(f'{label} detector set is incomplete or duplicated')
        for detector in detectors:
            allowed = {'OK', 'SKIPPED'} if detector['id'] == 'cv_libc_vs_syscall_dir' else {'OK'}
            if detector['status'] not in allowed:
                raise ValueError(f'{label} detector did not complete: {detector["id"]}')
            actual = sum(f['detector'] == detector['id'] for f in report['findings'])
            if detector['findings'] != actual:
                raise ValueError('Detector finding count is inconsistent')
        reports[label] = report
    if reports['clean']['findings']:
        raise ValueError('Clean baseline contains findings')

    expectations = [
        ('cv_proc_sysfs_modules', 'T1', 'CRITICAL', 'eph_testhide'),
        ('ki_ftrace_kprobes_taint', 'T7', 'HIGH', 'vfs_read'),
        ('ki_ftrace_kprobes_taint', 'T6', 'HIGH', 'tcp4_seq_show'),
        ('oob_dispatcher_prologues', 'T6', 'HIGH', 'tcp4_seq_show'),
        ('pe_loader_paths', 'T11', 'HIGH', '99-eph.rules'),
        ('bh_kthread_lineage', 'T12', 'HIGH', 'ppid=2'),
        ('ki_ebpf_inventory', 'T8', 'MEDIUM', 'bpf_prog'),
        ('pe_ld_preload', 'T9', 'HIGH', '/tmp/evil.so'),
        ('bh_audit_iouring_dmesg', 'T10', 'INFO', 'rings='),
    ]
    for detector, technique, severity, artifact in expectations:
        if not any(f['detector'] == detector and f['technique'] == technique
                   and f['severity'] == severity and artifact in f['artifact']
                   for f in reports['planted']['findings']):
            raise ValueError(f'Missing fixture result: {detector} {technique} {artifact}')

    watch = block(text, '@@@ WATCH BEGIN', '@@@ WATCH END')
    if re.findall(r'^watch_rc=(\d+)\r?$', watch, re.M) != ['0']:
        raise ValueError('Watch failed')
    if re.findall(r'^watch_ready=(\d+)\r?$', watch, re.M) != ['1']:
        raise ValueError('Watch was not ready before fixture events')
    events = [json.loads(line) for line in block(watch, '@@@ EVENTS BEGIN', '@@@ EVENTS END').splitlines()]
    summaries = [e for e in events if e.get('event') == 'SENSOR_SUMMARY']
    if len(summaries) != 1 or summaries[0].get('complete') is not True or summaries[0].get('lost_events') != 0 or summaries[0].get('pending_bytes') != 0:
        raise ValueError('Watch coverage or delivery was incomplete')
    summary = summaries[0]
    if summary.get('attached') != 5 or summary.get('expected') != 5 or summary.get('cpu_attachments', 0) < 5:
        raise ValueError('Watch tracepoint set was incomplete')
    for pid, sig in [(None, 31), (None, 63), (None, 64), (666, 18)]:
        if not any(e.get('event') == 'KILL_SIGNAL' and e.get('arg1') == sig
                   and (pid is None or e.get('arg0') == pid) and e.get('phase') == 'attempt' for e in events):
            raise ValueError(f'Missing signal attempt event {pid} {sig}')
    for kind in ['MODULE_LOAD', 'IO_URING_BULK']:
        if not any(e.get('event') == kind and e.get('phase') == 'attempt' for e in events):
            raise ValueError(f'Missing attempt event {kind}')
    return len(expectations) + 10


def main():
    try:
        passed = validate(Path(sys.argv[1]).read_text())
    except (ValueError, KeyError, TypeError, OSError, IndexError) as error:
        print(f'ASSERT FAIL {error}', file=sys.stderr)
        return 1
    print(f'SUMMARY pass={passed} fail=0')
    return 0


if __name__ == '__main__':
    sys.exit(main())
