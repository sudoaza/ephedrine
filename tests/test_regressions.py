#!/usr/bin/env python3
"""Unprivileged regression tests. All detector inputs are synthetic or isolated."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('lab_validate', REPO / 'lab/validate.py')
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
BASE = 0xffffffff81000000


def command(args, **kwargs):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=60, **kwargs)


def btf(variable='proc_pid_operations', structure='ops', header_size=24, *,
        callback_target=1, owner_target=0, variable_type=5, modifiers=(),
        duplicate_structure=False, duplicate_variable=False):
    strings = b'\0'
    names = {}
    for name in ['flags', 'callback', 'owner', structure, variable, 'int', 'alias']:
        names[name] = len(strings)
        strings += name.encode() + b'\0'

    def t(name, kind, value, n=0):
        return struct.pack('<III', names.get(name, 0), kind << 24 | n, value)

    types = t('', 13, 0)  # 1, function prototype
    types += t('', 2, callback_target)  # 2, callback pointer
    types += t('int', 1, 4) + struct.pack('<I', 32)  # 3
    types += t('', 2, owner_target)  # 4, data pointer
    ops = t(structure, 4, 24, 3)
    ops += struct.pack('<III', names['flags'], 3, 0)
    ops += struct.pack('<III', names['callback'], 2, 64)
    ops += struct.pack('<III', names['owner'], 4, 128)
    types += ops  # 5, structure
    var = t(variable, 14, variable_type) + struct.pack('<I', 1)
    types += var  # 6, actual variable type
    # Additional modifiers start at ID 7, so fixtures can express invalid
    # references, terminal void, or cycles without corrupting record framing.
    for kind, target in modifiers:
        types += t('alias', kind, target)
    if duplicate_structure:
        types += ops
    if duplicate_variable:
        types += var
    header = struct.pack('<HBBIIIII', 0xeb9f, 1, 0, header_size, 0, len(types), len(types), len(strings))
    return header.ljust(header_size, b'\0') + types + strings


class Regressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (REPO / 'build').mkdir(exist_ok=True)
        cls.temp = tempfile.TemporaryDirectory(prefix='regression-', dir=REPO / 'build')
        cls.root = Path(cls.temp.name)
        cls.flags = [os.environ.get('CC', 'gcc'), '-std=gnu11', '-O2', '-g', '-Wall', '-Wextra', '-Werror', '-DEPH_STATIC_BUILD', '-I' + str(REPO / 'include')]
        cls.objects = []
        sources = [p for p in sorted((REPO / 'src').glob('*.c')) if p.name != 'main.c'] + sorted((REPO / 'src/detectors').glob('*.c'))
        for source in sources:
            obj = cls.root / (source.stem + '.o')
            result = command([*cls.flags, '-c', source, '-o', obj])
            if result.returncode:
                raise RuntimeError(result.stderr)
            cls.objects.append(obj)
        cls.cli = cls.root / 'cli'
        result = command([*cls.flags, REPO / 'src/main.c', REPO / 'tests/cli_context.c', REPO / 'tests/sensor_placeholder.S', *cls.objects, '-Wl,--wrap=eph_ctx_init', '-o', cls.cli])
        if result.returncode:
            raise RuntimeError(result.stderr)

        # A larger build-time UAPI header must still accept the stable prefix.
        # Testing runtime header sizes on a 24-byte build host cannot prove it.
        shim = cls.root / 'extended-uapi/linux'
        shim.mkdir(parents=True)
        (shim / 'btf.h').write_text('''#define btf_header eph_system_btf_header
#include_next <linux/btf.h>
#undef btf_header
struct btf_header {
    __u16 magic;
    __u8 version, flags;
    __u32 hdr_len, type_off, type_len, str_off, str_len;
    __u32 future_fields[16];
};
_Static_assert(sizeof(struct btf_header) > 24, "expanded test header required");
''')
        extended_btf = cls.root / 'extended_btf.o'
        result = command([*cls.flags, '-I' + str(shim.parent), '-c', REPO / 'src/btf.c', '-o', extended_btf])
        if result.returncode:
            raise RuntimeError(result.stderr)
        cls.extended_cli = cls.root / 'cli_extended_uapi'
        result = command([*cls.flags, REPO / 'src/main.c', REPO / 'tests/cli_context.c', REPO / 'tests/sensor_placeholder.S',
                          *[p for p in cls.objects if p.stem != 'btf'], extended_btf,
                          '-Wl,--wrap=eph_ctx_init', '-o', cls.extended_cli])
        if result.returncode:
            raise RuntimeError(result.stderr)
        cls.watch = cls.root / 'watch_format'
        result = command([*cls.flags, REPO / 'tests/watch_format.c', REPO / 'tests/sensor_placeholder.S', *[p for p in cls.objects if p.stem != 'behavioral'], '-o', cls.watch])
        if result.returncode:
            raise RuntimeError(result.stderr)

        cls.runner = cls.root / 'watch_runner'
        result = command([*cls.flags, REPO / 'tests/watch_runner.c', REPO / 'tests/sensor_placeholder.S', *[p for p in cls.objects if p.stem != 'behavioral'], '-o', cls.runner])
        if result.returncode:
            raise RuntimeError(result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix='case-', dir=self.root)
        self.files = Path(self.case.name)
        self.addCleanup(self.case.cleanup)
        for directory in ['proc', 'sys', 'etc']:
            (self.files / directory).mkdir()
        self.env = {**os.environ, 'EPH_TEST_ROOT': str(self.files)}
        self.symbols = self.files / 'symbols'
        self.symbols.write_text(f'{BASE:016x} T _stext\n{BASE+0x1000:016x} T _etext\n')
        self.dump = self.files / 'dump'
        self.data = bytearray(0x3000)
        self.data[:0x1000] = b'\x90' * 0x1000
        self.write_dump()

    def write_dump(self, machine=62, endian=1):
        ident = b'\x7fELF' + bytes([2, endian, 1]) + bytes(9)
        h = struct.pack('<16sHHIQQQIHHHHHH', ident, 4, machine, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        p = struct.pack('<IIQQQQQQ', 1, 7, 0x1000, BASE, 0, len(self.data), len(self.data), 0x1000)
        self.dump.write_bytes((h + p).ljust(0x1000, b'\0') + self.data)

    def symbol(self, name, offset, kind='D'):
        with self.symbols.open('a') as stream:
            stream.write(f'{BASE+offset:016x} {kind} {name}\n')

    def symbol_record_orders(self):
        records = self.symbols.read_text().splitlines(keepends=True)
        return [''.join(order) for order in (records, records[::-1], records[2:] + records[:2])]

    def scan(self, *args, offline=True, cli=None):
        extra = ['--memdump', self.dump, '--kallsyms', self.symbols] if offline else []
        run = command([cli or self.cli, '--json', *extra, *args], env=self.env)
        return run, json.loads(run.stdout) if run.stdout else None

    def test_detector_error_fails_cli(self):
        run, report = self.scan('-d', 'cv_proc_sysfs_modules', offline=False)
        self.assertEqual(run.returncode, 1)
        self.assertFalse(report['complete'])
        self.assertEqual(report['detectors'][0]['status'], 'ERROR')

    def test_unknown_detector(self):
        run, report = self.scan('-d', 'missing', offline=False)
        self.assertEqual(run.returncode, 1)
        self.assertIsNone(report)

    def test_core_profile_retains_original_offline_scope(self):
        run, report = self.scan('--profile', 'core')
        self.assertEqual(len(report['detectors']), 3)
        self.assertEqual(report['profile'], 'core')

    def test_core_profile_rejects_extended_inputs(self):
        run, report = self.scan('--profile', 'core', '-e', 'platform', offline=False)
        self.assertEqual(run.returncode, 1)

    def test_empty_input_paths_cannot_silently_change_source(self):
        for option in ['--memdump','--kallsyms','--btf','--vmlinux','--bpf-obj','--detector']:
            run = command([self.cli, option, ''], env=self.env)
            self.assertEqual(run.returncode, 1, option)

    def test_configured_inputs_cannot_be_silently_excluded(self):
        run = command([self.cli, '-d', 'oob_syscall_table', '--evidence', 'receipt'], env=self.env)
        self.assertEqual(run.returncode, 1)

    def test_watch_cannot_silently_ignore_firmware_inputs(self):
        run = command([self.cli, '--watch', '1', '--firmware-image', 'capture.bin'], env=self.env)
        self.assertEqual(run.returncode, 1)

    def test_conflicting_engine_detector(self):
        run, _ = self.scan('-e', 'cross_view', '-d', 'ki_ebpf_inventory', offline=False)
        self.assertEqual(run.returncode, 1)

    def test_invalid_watch_durations(self):
        for value in ['-1', 'oops', '1x', '999999999999999999999999']:
            run = command([self.cli, '--watch', value], env=self.env)
            self.assertEqual(run.returncode, 1)

    def test_offline_input_rules(self):
        for args in [['--memdump', self.dump], ['--memdump', self.dump, '--kallsyms', self.symbols, '--watch', '1'], ['--memdump', self.dump, '--kallsyms', self.symbols, '-d', 'pe_ld_preload']]:
            self.assertEqual(command([self.cli, *args], env=self.env).returncode, 1)

    def test_offline_has_no_live_detectors_or_host_metadata(self):
        run, report = self.scan()
        self.assertEqual({d['id'] for d in report['detectors']}, {'oob_syscall_table','oob_dispatcher_prologues','oob_vfs_ops_integrity','dkom_task_consistency','dkom_credential_integrity','dkom_module_integrity'})
        self.assertTrue(all(d['engine'] == 'out_of_band' for d in report['detectors']))
        self.assertTrue(report['kernel'].startswith('offline'))
        self.assertEqual(report['source'], str(self.dump))
        self.assertEqual(run.returncode, 1)

    def test_zero_memory_targets_are_incomplete(self):
        for detector in ['oob_syscall_table', 'oob_dispatcher_prologues', 'oob_vfs_ops_integrity']:
            run, report = self.scan('-d', detector)
            self.assertEqual(run.returncode, 1)
            self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')

    def test_requested_vmlinux_failure_is_incomplete(self):
        self.symbol('vfs_read', 0x100, 'T')
        run, report = self.scan('-d', 'oob_dispatcher_prologues', '--vmlinux', self.files / 'absent')
        self.assertEqual(run.returncode, 1)
        self.assertIn('compared=0', report['detectors'][0]['note'])

    def test_clean_prologue_completes(self):
        self.symbol('vfs_read', 0x100, 'T')
        run, report = self.scan('-d', 'oob_dispatcher_prologues')
        self.assertEqual(run.returncode, 0)
        self.assertTrue(report['complete'])

    def test_empty_cgroup_view_is_incomplete(self):
        cgroup = self.files / 'sys/fs/cgroup'
        cgroup.mkdir(parents=True)
        (cgroup / 'cgroup.procs').write_text('0\n')
        run, report = self.scan('-d', 'cv_proc_cgroup_procs', offline=False)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')

    def test_static_libc_diagnostic_is_explicitly_skipped(self):
        run, report = self.scan('-d', 'cv_libc_vs_syscall_dir', offline=False)
        self.assertEqual(run.returncode, 0)
        self.assertEqual(report['detectors'][0]['status'], 'SKIPPED')

    def typed_ops(self, pointer=BASE + 0x100, table='proc_pid_operations'):
        self.symbol(table, 0x2000)
        self.symbol('following_data', 0x2018)
        struct.pack_into('<QQQQ', self.data, 0x2000, BASE + 0x300000, pointer, BASE + 0x400000, BASE + 0x500000)
        self.write_dump()
        path = self.files / 'kernel.btf'
        path.write_bytes(btf(variable=table))
        return path

    def test_typed_ops_ignore_flags_owner_and_adjacent_data(self):
        path = self.typed_ops()
        run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
        self.assertEqual(run.returncode, 0)
        self.assertEqual(report['findings'], [])
        self.assertIn('callbacks=1', report['detectors'][0]['note'])
        self.assertIn('variable_types=1 fallback_types=0', report['detectors'][0]['note'])
        self.assertIn('proc_pid_operations: BTF variable type', report['detectors'][0]['coverage'])

    def test_typed_ops_detect_unexpected_callback(self):
        path = self.typed_ops(BASE + 0x900000)
        run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
        self.assertEqual(run.returncode, 2)
        self.assertEqual(report['findings'][0]['severity'], 'CRITICAL')
        self.assertIn('+0x8', report['findings'][0]['artifact'])

    def test_btf_header_sizes_are_accepted(self):
        path = self.typed_ops()
        for size in (24, 32):
            path.write_bytes(btf(header_size=size))
            run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
            self.assertEqual(run.returncode, 0, size)
            self.assertIn('callbacks=1', report['detectors'][0]['note'])

    def test_btf_prefix_is_independent_of_build_header_size(self):
        path = self.typed_ops()
        for size in (24, 32):
            with self.subTest(input_header_size=size):
                path.write_bytes(btf(header_size=size))
                run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path, cli=self.extended_cli)
                self.assertEqual(run.returncode, 0, report)
                self.assertEqual(report['findings'], [])
                self.assertIn('callbacks=1', report['detectors'][0]['note'])

    def test_invalid_nonzero_pointer_targets_are_incomplete(self):
        path = self.typed_ops()
        for field in ('callback_target', 'owner_target'):
            with self.subTest(field=field):
                path.write_bytes(btf(**{field: 99}))
                run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
                self.assertEqual(run.returncode, 1, report)
                self.assertFalse(report['complete'])
                self.assertEqual(report['findings'], [])
                self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')
                self.assertIn('callbacks=0', report['detectors'][0]['note'])

    def test_cyclic_pointer_target_modifiers_are_incomplete(self):
        path = self.typed_ops()
        # A self-referential TYPEDEF is a malformed modifier chain. A pointer
        # pointing to itself would instead be a legitimate data-pointer type.
        for field in ('callback_target', 'owner_target'):
            with self.subTest(field=field):
                path.write_bytes(btf(**{field: 7}, modifiers=((8, 7),)))
                run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
                self.assertEqual(run.returncode, 1, report)
                self.assertFalse(report['complete'])
                self.assertEqual(report['findings'], [])
                self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')

    def test_void_and_qualified_void_data_pointers_remain_accepted(self):
        path = self.typed_ops()
        targets = [(0, ()), (3, ())]
        targets += [(7, ((kind, 0),)) for kind in (8, 9, 10, 11, 18)]
        targets += [(7, ((8, 8), (10, 9), (18, 0)))]
        for target, modifiers in targets:
            with self.subTest(target=target, modifiers=modifiers):
                path.write_bytes(btf(owner_target=target, modifiers=modifiers))
                run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
                self.assertEqual(run.returncode, 0, report)
                self.assertEqual(report['findings'], [])
                self.assertIn('callbacks=1', report['detectors'][0]['note'])

    def test_typed_ops_without_btf_variable_use_declared_structure(self):
        for pointer, code in ((BASE + 0x100, 0), (BASE + 0x900000, 2)):
            path = self.typed_ops(pointer)
            path.write_bytes(btf('unrelated_percpu', 'file_operations'))
            run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
            self.assertEqual(run.returncode, code)
            self.assertIn('callbacks=1', report['detectors'][0]['note'])
            self.assertIn('variable_types=0 fallback_types=1', report['detectors'][0]['note'])
            self.assertIn('proc_pid_operations: declared fallback struct=file_operations', report['detectors'][0]['coverage'])

    def test_declared_fallback_covers_inode_and_network_tables(self):
        for table, structure in [('proc_root_inode_operations', 'inode_operations'),
                                 ('tcp4_seq_ops', 'seq_operations')]:
            with self.subTest(table=table):
                self.symbols.write_text(f'{BASE:016x} T _stext\n{BASE+0x1000:016x} T _etext\n')
                path = self.typed_ops(table=table)
                path.write_bytes(btf('unrelated_percpu', structure))
                run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
                self.assertEqual(run.returncode, 0, report)
                self.assertIn('variable_types=0 fallback_types=1', report['detectors'][0]['note'])
                self.assertIn(f'{table}: declared fallback struct={structure}', report['detectors'][0]['coverage'])
                for name in ['proc_root_operations', 'proc_root_inode_operations',
                             'proc_tgid_base_operations', 'proc_pid_operations',
                             'tcp4_seq_ops', 'tcp6_seq_ops', 'udp_seq_ops', 'udp6_seq_ops']:
                    reason = 'declared fallback' if name == table else 'not present'
                    self.assertIn(f'{name}: {reason}', report['detectors'][0]['coverage'])

    def test_ambiguous_named_structure_cannot_supply_fallback(self):
        path = self.typed_ops()
        path.write_bytes(btf('unrelated_percpu', 'file_operations', duplicate_structure=True))
        run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
        self.assertEqual(run.returncode, 1, report)
        self.assertFalse(report['complete'])
        self.assertEqual(report['findings'], [])
        self.assertIn('variable_types=0 fallback_types=0', report['detectors'][0]['note'])

    def test_malformed_matching_variable_cannot_use_named_fallback(self):
        path = self.typed_ops()
        for options in ({'variable_type': 0}, {'variable_type': 99},
                        {'variable_type': 3}, {'duplicate_variable': True}):
            with self.subTest(options=options):
                path.write_bytes(btf(structure='file_operations', **options))
                run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
                self.assertEqual(run.returncode, 1, report)
                self.assertFalse(report['complete'])
                self.assertEqual(report['findings'], [])
                self.assertIn('variable_types=0 fallback_types=0', report['detectors'][0]['note'])

    def test_unknown_variable_and_structure_is_incomplete(self):
        path = self.typed_ops()
        path.write_bytes(btf('unrelated_percpu', 'unrelated_ops'))
        run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(report['findings'], [])

    def test_module_owned_ops_table_is_incomplete_not_hooked(self):
        path = self.typed_ops(BASE + 0x900000)
        self.symbols.write_text(self.symbols.read_text().replace(
            'proc_pid_operations', 'proc_pid_operations\t[fixture]'))
        run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(report['findings'], [])
        self.assertIn('module_tables=1 ambiguous_tables=0', report['detectors'][0]['note'])
        self.assertIn('proc_pid_operations: skipped module owner=fixture', report['detectors'][0]['coverage'])

    def test_conflicting_same_address_alias_is_incomplete_in_every_order(self):
        path = self.typed_ops(BASE + 0x900000)
        self.symbol('same_address_alias\t[fixture]', 0x2000)
        for records in self.symbol_record_orders():
            self.symbols.write_text(records)
            run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
            self.assertEqual(run.returncode, 1, report)
            self.assertFalse(report['complete'])
            self.assertEqual(report['findings'], [])
            self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')
            self.assertIn('ambiguous_tables=1', report['detectors'][0]['note'])
            self.assertIn('proc_pid_operations: skipped ambiguous symbol address/owner', report['detectors'][0]['coverage'])

    def test_conflicting_named_duplicates_are_incomplete_in_every_order(self):
        path = self.typed_ops(BASE + 0x900000)
        original = self.symbols.read_text()
        for address, owner in [(BASE + 0x2040, ''), (BASE + 0x2000, '\t[fixture]'), (0, '')]:
            self.symbols.write_text(original + f'{address:016x} D proc_pid_operations{owner}\n')
            for records in self.symbol_record_orders():
                with self.subTest(address=hex(address), owner=owner, records=records):
                    self.symbols.write_text(records)
                    run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
                    self.assertEqual(run.returncode, 1, report)
                    self.assertFalse(report['complete'])
                    self.assertEqual(report['findings'], [])
                    self.assertIn('ambiguous_tables=1', report['detectors'][0]['note'])

    def test_consistent_aliases_and_identical_duplicates_are_accepted_in_every_order(self):
        path = self.typed_ops()
        self.symbol('proc_pid_operations', 0x2000)
        self.symbol('same_address_core_alias', 0x2000)
        orders = self.symbol_record_orders()
        for pointer, code in [(BASE + 0x100, 0), (BASE + 0x900000, 2)]:
            struct.pack_into('<Q', self.data, 0x2008, pointer)
            self.write_dump()
            for records in orders:
                with self.subTest(pointer=hex(pointer), records=records):
                    self.symbols.write_text(records)
                    run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
                    self.assertEqual(run.returncode, code, report)
                    self.assertTrue(report['complete'])
                    self.assertIn('callbacks=1', report['detectors'][0]['note'])
                    self.assertIn('ambiguous_tables=0', report['detectors'][0]['note'])
                    self.assertEqual([f['severity'] for f in report['findings']], ['CRITICAL'] if code else [])

    def test_known_zero_address_table_keeps_partial_scan_incomplete(self):
        path = self.typed_ops()
        with self.symbols.open('a') as stream:
            stream.write('0000000000000000 D tcp4_seq_ops\n0000000000000000 D unrelated_redacted_symbol\t[fixture]\n')
        for records in self.symbol_record_orders():
            self.symbols.write_text(records)
            run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
            self.assertEqual(run.returncode, 1, report)
            self.assertFalse(report['complete'])
            self.assertEqual(report['findings'], [])
            self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')
            self.assertIn('callbacks=1', report['detectors'][0]['note'])
            self.assertIn('ambiguous_tables=0', report['detectors'][0]['note'])
            self.assertIn('tcp4_seq_ops: skipped address unavailable', report['detectors'][0]['coverage'])

    def test_core_alert_and_module_skip_retain_critical_and_partial_exit(self):
        path = self.typed_ops(BASE + 0x900000)
        self.symbol('udp6_seq_ops\t[fixture]', 0x2040)
        self.symbol('following_module_data', 0x2058)
        run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
        self.assertEqual(run.returncode, 3, report)
        self.assertFalse(report['complete'])
        self.assertEqual([f['severity'] for f in report['findings']], ['CRITICAL'])
        self.assertIn('proc_pid_operations+0x8', report['findings'][0]['artifact'])
        self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')
        self.assertIn('callbacks=1', report['detectors'][0]['note'])
        self.assertIn('udp6_seq_ops: skipped module owner=fixture', report['detectors'][0]['coverage'])

    def test_missing_type_metadata_is_incomplete(self):
        self.typed_ops()
        run, report = self.scan('-d', 'oob_vfs_ops_integrity')
        self.assertEqual(run.returncode, 1)
        self.assertEqual(report['findings'], [])

    def test_short_symbol_bound_rejects_mismatched_type(self):
        path = self.typed_ops()
        self.symbol('short_boundary', 0x2010)
        run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(report['findings'], [])

    def test_malformed_btf_is_incomplete(self):
        path = self.typed_ops()
        for data in [b'', btf()[:-5], btf()[:24], b'\0' * 32]:
            path.write_bytes(data)
            run, report = self.scan('-d', 'oob_vfs_ops_integrity', '--btf', path)
            self.assertEqual(run.returncode, 1)
            self.assertEqual(report['findings'], [])

    def test_alert_and_partial_coverage_has_distinct_exit(self):
        self.symbol('sys_call_table', 0x2000)
        self.symbol('next_object', 0x2010)
        struct.pack_into('<QQ', self.data, 0x2000, BASE + 0x100, BASE + 0x900000)
        self.write_dump()
        run, report = self.scan()
        self.assertEqual(run.returncode, 3)
        self.assertFalse(report['complete'])
        self.assertTrue(report['findings'])

    def test_unsupported_architecture_and_endianness(self):
        self.symbol('vfs_read', 0x100, 'T')
        for machine, endian in [(183, 1), (62, 2)]:
            self.write_dump(machine, endian)
            run, report = self.scan('-d', 'oob_dispatcher_prologues')
            self.assertEqual(run.returncode, 1)
            self.assertFalse(report['complete'])

    def test_truncated_elf_is_rejected(self):
        self.dump.write_bytes(self.dump.read_bytes()[:-100])
        run, report = self.scan('-d', 'oob_dispatcher_prologues')
        self.assertEqual(run.returncode, 1)
        self.assertEqual(report['findings'], [])

    def image(self):
        assembly = self.files / 'image.S'
        assembly.write_text('.text\n.global vfs_read\n.type vfs_read,@function\nvfs_read:\n.rept 32\n.byte 0x90\n.endr\n.size vfs_read, .-vfs_read\n')
        obj = self.files / 'image.o'
        image = self.files / 'vmlinux'
        result = command([self.flags[0], '-c', assembly, '-o', obj])
        self.assertEqual(result.returncode, 0, result.stderr)
        result = command(['ld', '-Ttext', hex(BASE), '-e', 'vfs_read', obj, '-o', image])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.symbol('vfs_read', 0, 'T')
        return image

    def test_valid_vmlinux_comparison_completes(self):
        image = self.image()
        run, report = self.scan('-d', 'oob_dispatcher_prologues', '--vmlinux', image)
        self.assertEqual(run.returncode, 0)
        self.assertIn('compared=1', report['detectors'][0]['note'])
        self.assertEqual(report['findings'], [])

    def test_byte_difference_is_review_evidence(self):
        image = self.image()
        self.data[10] = 0x91
        self.write_dump()
        run, report = self.scan('-d', 'oob_dispatcher_prologues', '--vmlinux', image)
        self.assertEqual(run.returncode, 0)
        self.assertEqual([f['severity'] for f in report['findings']], ['MEDIUM'])

    def test_malformed_vmlinux_sections_are_rejected(self):
        image = self.image()
        original = image.read_bytes()
        for data in [original[:64], original[:-20], b'\0' * 64]:
            image.write_bytes(data)
            run, report = self.scan('-d', 'oob_dispatcher_prologues', '--vmlinux', image)
            self.assertEqual(run.returncode, 1)
            self.assertFalse(report['complete'])

    def test_truncated_lime_is_rejected(self):
        self.dump.write_bytes(struct.pack('<IIQQ8s', 0x4c694d45, 1, 0, 4095, b'\0' * 8) + b'x')
        run, report = self.scan('-d', 'oob_dispatcher_prologues')
        self.assertEqual(run.returncode, 1)
        self.assertFalse(report['complete'])

    def test_watch_json_escaping_and_bounded_comm(self):
        result = command([self.watch])
        self.assertEqual(result.returncode, 0)
        events = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(events[0]['comm'], 'a"b\\c\n\t')
        self.assertEqual(events[1]['comm'], 'x' * 16)
        self.assertEqual(events[2]['comm'], '\u00ffé')
        self.assertEqual(events[0]['phase'], 'attempt')
        self.assertEqual([e['consumer_seq'] for e in events], [1,2,3,4])
        self.assertEqual(events[3]['event'], 'SENSOR_HEARTBEAT')
        self.assertTrue(all(e['sequence_source'] == 'consumer' for e in events))

    def watch_object(self):
        strings = b'\0.shstrtab\0tp/syscalls/sys_enter_kill\0'
        code = bytes.fromhex('b7000000000000009500000000000000')
        ident = b'\x7fELF' + bytes([2, 1, 1]) + bytes(9)
        header = struct.pack('<16sHHIQQQIHHHHHH', ident, 1, 247, 1, 0, 0, 128, 0, 64, 0, 0, 64, 3, 1)
        data = bytearray(128 + 3 * 64)
        data[:64] = header
        data[64:64+len(strings)] = strings
        data[104:120] = code
        struct.pack_into('<IIQQQQIIQQ', data, 192, 1, 3, 0, 0, 64, len(strings), 0, 0, 1, 0)
        struct.pack_into('<IIQQQQIIQQ', data, 256, 11, 1, 4, 0, 104, len(code), 0, 0, 8, 0)
        path = self.files / 'sensor.o'
        path.write_bytes(data)
        ids = self.files / 'sys/kernel/tracing/events/syscalls/sys_enter_kill/id'
        ids.parent.mkdir(parents=True)
        ids.write_text('123\n')
        online = self.files / 'sys/devices/system/cpu/online'
        online.parent.mkdir(parents=True)
        online.write_text('0-1\n')
        return path

    def test_watch_attaches_all_cpus(self):
        path = self.watch_object()
        run = command([self.runner, path, self.files / 'sys', 'ok'])
        self.assertEqual(run.returncode, 0, run.stderr)
        summary, result = [json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual(result, dict(result=0, cpus_seen=3))
        self.assertEqual(summary['cpu_attachments'], 2)
        self.assertTrue(summary['complete'])

    def test_watch_handles_sparse_cpu_ids(self):
        path = self.watch_object()
        (self.files / 'sys/devices/system/cpu/online').write_text('0,2\n')
        run = command([self.runner, path, self.files / 'sys', 'ok'])
        summary, result = [json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual(result, dict(result=0, cpus_seen=5))
        self.assertEqual(summary['cpu_attachments'], 2)

    def test_watch_partial_attachment_and_runtime_errors_fail(self):
        path = self.watch_object()
        for mode in ['partial', 'mmap', 'poll', 'loss']:
            run = command([self.runner, path, self.files / 'sys', mode])
            lines = [json.loads(line) for line in run.stdout.splitlines()]
            self.assertLess(lines[-1]['result'], 0, mode)
            if mode in ['poll', 'loss']:
                self.assertFalse(lines[0]['complete'])

    def test_malformed_sensor_object_is_rejected(self):
        path = self.watch_object()
        for data in [b'', path.read_bytes()[:127], b'\0' * 64]:
            path.write_bytes(data)
            run = command([self.runner, path, self.files / 'sys', 'ok'])
            result = json.loads(run.stdout)
            self.assertLess(result['result'], 0)
            self.assertEqual(result['cpus_seen'], 0)


def valid_lab_log():
    clean = {'complete': True, 'exit_code': 0, 'detectors': [], 'findings': []}
    for detector in sorted(lab.DETECTORS):
        clean['detectors'].append({'id': detector, 'status': 'OK', 'findings': 0})
    planted = copy.deepcopy(clean)
    planted['exit_code'] = 2
    rows = [('cv_proc_sysfs_modules', 'T1', 'CRITICAL', 'eph_testhide'), ('ki_ftrace_kprobes_taint', 'T7', 'HIGH', 'vfs_read'), ('ki_ftrace_kprobes_taint', 'T6', 'HIGH', 'tcp4_seq_show'), ('oob_dispatcher_prologues', 'T6', 'HIGH', 'tcp4_seq_show'), ('pe_loader_paths', 'T11', 'HIGH', '99-eph.rules'), ('bh_kthread_lineage', 'T12', 'HIGH', 'ppid=2'), ('ki_ebpf_inventory', 'T8', 'MEDIUM', 'bpf_prog'), ('pe_ld_preload', 'T9', 'HIGH', '/tmp/evil.so'), ('bh_audit_iouring_dmesg', 'T10', 'INFO', 'rings=1')]
    for detector, technique, severity, artifact in rows:
        planted['findings'].append(dict(detector=detector, technique=technique, severity=severity, artifact=artifact))
    for d in planted['detectors']:
        d['findings'] = sum(f['detector'] == d['id'] for f in planted['findings'])
    text = ''
    for label, code, report in [('clean', 0, clean), ('planted', 2, planted)]:
        text += f'@@@ SCAN {label} BEGIN\nexit={code}\n@@@ REPORT {label} BEGIN\n{json.dumps(report)}\n@@@ REPORT {label} END\n@@@ SCAN {label} END\n'
    events = [dict(event='KILL_SIGNAL', phase='attempt', arg0=pid, arg1=sig) for pid, sig in [(99999, 31), (99999, 63), (99999, 64), (666, 18)]]
    events += [dict(event=kind, phase='attempt') for kind in ['MODULE_LOAD', 'IO_URING_BULK']]
    events.append(dict(event='SENSOR_SUMMARY', complete=True, lost_events=0, pending_bytes=0, attached=5, expected=5, cpu_attachments=10))
    text += '@@@ WATCH BEGIN\nwatch_ready=1\nwatch_rc=0\n@@@ EVENTS BEGIN\n' + '\n'.join(json.dumps(e) for e in events) + '\n@@@ EVENTS END\n@@@ WATCH END\n@@@ DONE\n'
    return text


class LabValidation(unittest.TestCase):
    def test_valid_structured_lab_output(self):
        self.assertGreater(lab.validate(valid_lab_log()), 0)

    def test_failed_or_truncated_output_rejected(self):
        valid = valid_lab_log()
        for text in ['scanner error', '', 'ASSERT FAIL synthetic\nSUMMARY pass=0 fail=1', valid.replace('@@@ DONE', ''), valid + '\nASSERT FAIL synthetic', valid.replace('watch_rc=0', 'watch_rc=1'), valid.replace('watch_ready=1', 'watch_ready=0'), valid.replace('"lost_events": 0', '"lost_events": 1'), valid.replace('"pending_bytes": 0', '"pending_bytes": 8'), valid.replace('"attached": 5', '"attached": 4')]:
            with self.assertRaises((ValueError, KeyError, TypeError)):
                lab.validate(text)

    def test_incomplete_or_duplicate_detectors_rejected(self):
        valid = valid_lab_log()
        for text in [valid.replace('"complete": true', '"complete": false'), valid.replace('"status": "OK"', '"status": "ERROR"'), valid.replace('"id": "cv_proc_cgroup_procs"', '"id": "cv_proc_sysfs_modules"')]:
            with self.assertRaises(ValueError):
                lab.validate(text)

    def test_wrong_artifact_or_technique_rejected(self):
        valid = valid_lab_log()
        for text in [valid.replace('eph_testhide', 'other_module'), valid.replace('"technique": "T7"', '"technique": "T6"'), valid.replace('"severity": "CRITICAL"', '"severity": "INFO"')]:
            with self.assertRaises(ValueError):
                lab.validate(text)

    def test_duplicate_markers_rejected(self):
        with self.assertRaises(ValueError):
            lab.validate(valid_lab_log() + '@@@ REPORT clean BEGIN\n')


if __name__ == '__main__':
    unittest.main(verbosity=2)
