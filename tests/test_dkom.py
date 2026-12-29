"""DKOM checks operate on synthetic object graphs, never loaded kernel fixtures."""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from support import build_scanner

BASE = 0xffff888000000000


class BTFBuilder:
    def __init__(self):
        self.strings = bytearray(b'\0')
        self.names = {}
        self.types = []

    def name(self, value):
        if not value:
            return 0
        if value not in self.names:
            self.names[value] = len(self.strings)
            self.strings.extend(value.encode() + b'\0')
        return self.names[value]

    def add(self, name, kind, value, extra=b'', count=0):
        self.types.append(struct.pack('<III', self.name(name), kind << 24 | count, value) + extra)
        return len(self.types)

    def structure(self, name, size, members):
        extra = b''.join(struct.pack('<III', self.name(n), type_id, offset * 8) for n, type_id, offset in members)
        return self.add(name, 4, size, extra, len(members))

    def raw(self):
        types = b''.join(self.types)
        return struct.pack('<HBBIIIII', 0xeb9f, 1, 0, 24, 0, len(types), len(types), len(self.strings)) + types + self.strings


def task_btf(array_count=0):
    b = BTFBuilder()
    u32 = b.add('unsigned_int', 1, 4, struct.pack('<I', 32))
    u64 = b.add('unsigned_long', 1, 8, struct.pack('<I', 64))
    pointer = b.add('', 2, 0)
    head = b.structure('list_head', 16, [('next', pointer, 0), ('prev', pointer, 8)])
    common = b.structure('ns_common', 4, [('inum', u32, 0)])
    b.structure('pid_namespace', 8, [('ns', common, 0)])
    b.structure('user_namespace', 8, [('ns', common, 0)])
    upid = b.structure('upid', 16, [('nr', u32, 0), ('ns', pointer, 8)])
    array = b.add('', 3, 0, struct.pack('<III', upid, u32, array_count))
    b.structure('pid', 8 + array_count * 16, [('level', u32, 0), ('numbers', array, 8)])
    atomic = b.structure('atomic_t', 4, [('counter', u32, 0)])
    kuid = b.structure('kuid_t', 4, [('val', u32, 0)])
    b.structure('cred', 24, [('usage', atomic, 0), ('uid', kuid, 4), ('gid', kuid, 8), ('user_ns', pointer, 16)])
    name_array = b.add('', 3, 0, struct.pack('<III', b.add('char', 1, 1, struct.pack('<I', 8)), u32, 16))
    b.structure('module', 32, [('list', head, 0), ('name', name_array, 16)])
    b.structure('task_struct', 64, [('tasks', head, 0), ('pid', u32, 16), ('tgid', u32, 20),
        ('start_boottime', u64, 24), ('exit_state', u32, 32), ('cred', pointer, 40),
        ('real_cred', pointer, 48), ('thread_pid', pointer, 56)])
    return b.raw()


class DKOM(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='ephedrine-dkom-')
        cls.root = Path(cls.temp.name)
        cls.cli = build_scanner(cls.root / 'build')

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix='case-', dir=self.root)
        self.addCleanup(self.case.cleanup)
        self.files = Path(self.case.name)
        self.data = bytearray(0x8000)
        self.dump = self.files / 'memory'
        self.btf = self.files / 'kernel.btf'
        self.btf.write_bytes(task_btf())
        self.ks = self.files / 'kallsyms'
        self.ks.write_text(f'{BASE+0x1000:016x} D init_task\nffffffff81000000 T _stext\nffffffff82000000 T _etext\n')
        self.inventory = self.files / 'inventory'
        self.task(0x1000, 0, 0, 0x1100, 0x1100, 0x6000, 0x7000)
        self.task(0x1100, 11, 100, 0x1000, 0x1000, 0x6100, 0x7100)
        self.task(0x1200, 22, 200, 0x1200, 0x1200, 0x6200, 0x7200)
        struct.pack_into('<I', self.data, 0x5000, 42)
        struct.pack_into('<I', self.data, 0x5100, 84)
        self.write_elf()
        self.inventory_rows([(11, 100, 42, 0x1100)])

    def task(self, offset, pid, start, next_task, previous_task, pid_offset, cred_offset, level=0):
        struct.pack_into('<QQIIQI4xQQQ', self.data, offset,
            BASE + next_task, BASE + previous_task, pid, pid, start, 0,
            BASE + cred_offset, BASE + cred_offset, BASE + pid_offset)
        struct.pack_into('<I', self.data, pid_offset, level)
        for index in range(level + 1):
            struct.pack_into('<I4xQ', self.data, pid_offset + 8 + index * 16,
                pid, BASE + (0x5100 if index else 0x5000))
        struct.pack_into('<III4xQ', self.data, cred_offset, 4, 0, 0, BASE + 0x5000)

    def inventory_rows(self, rows, acquisition='snapshot-A', source='external_snapshot'):
        text = f'EPH_TASK_INVENTORY_V1\nacquisition_id={acquisition}\nscope=process_leaders\nsource={source}\n'
        for pid, start, namespace, address in rows:
            text += f'process {pid} {pid} {start} {namespace} {BASE+address:016x}\n'
        self.inventory.write_text(text)

    def write_elf(self):
        ident = b'\x7fELF' + bytes([2, 1, 1]) + bytes(9)
        header = struct.pack('<16sHHIQQQIHHHHHH', ident, 4, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        program = struct.pack('<IIQQQQQQ', 1, 7, 0x1000, BASE, 0, len(self.data), len(self.data), 0x1000)
        self.dump.write_bytes((header + program).ljust(0x1000, b'\0') + self.data)

    def write_lime(self, huge=False):
        physical_base = 0x200000 if huge else 0x8000
        ram = bytearray(physical_base + len(self.data))
        ram[physical_base:] = self.data
        struct.pack_into('<Q', ram, 0x1000 + ((BASE >> 39) & 511) * 8, 0x2003)
        struct.pack_into('<Q', ram, 0x2000 + ((BASE >> 30) & 511) * 8, 0x3003)
        if huge:
            struct.pack_into('<Q', ram, 0x3000 + ((BASE >> 21) & 511) * 8, physical_base | 0x83)
        else:
            struct.pack_into('<Q', ram, 0x3000 + ((BASE >> 21) & 511) * 8, 0x4003)
            for page in range(len(self.data) // 4096):
                struct.pack_into('<Q', ram, 0x4000 + (((BASE >> 12) + page) & 511) * 8, (physical_base + page * 4096) | 3)
        header = struct.pack('<IIQQ8s', 0x4c694d45, 1, 0, len(ram) - 1, b'\0' * 8)
        self.dump.write_bytes(header + ram)

    def scan(self, detector='dkom_task_consistency', inventory=True, acquisition='snapshot-A', root=None):
        args = [self.cli, '--json', '--memdump', self.dump, '--kallsyms', self.ks,
            '--btf', self.btf, '-d', detector, '--acquisition-id', acquisition]
        if inventory:
            args += ['--task-inventory', self.inventory]
        if root is not None:
            args += ['--page-table-root', hex(root)]
        env = {**os.environ, 'EPH_TEST_ROOT': str(self.files)}
        result = subprocess.run([str(x) for x in args], capture_output=True, text=True, timeout=30, env=env)
        self.assertTrue(result.stdout, result.stderr)
        return result.returncode, json.loads(result.stdout)

    def test_default_live_dkom_is_explicitly_skipped(self):
        run = subprocess.run([str(self.cli), '--json', '-e', 'out_of_band'], env={**os.environ, 'EPH_TEST_ROOT': str(self.files)}, capture_output=True, text=True, timeout=30)
        report = json.loads(run.stdout)
        results = [r for r in report['detectors'] if r['id'].startswith('dkom_')]
        self.assertEqual(len(results), 3)
        self.assertTrue(all(r['status'] == 'SKIPPED' for r in results))
        self.assertTrue(all('offline' in r['coverage'] for r in results))

    def test_explicit_live_dkom_is_incomplete(self):
        run = subprocess.run([str(self.cli), '--json', '-d', 'dkom_task_consistency'], env={**os.environ, 'EPH_TEST_ROOT': str(self.files)}, capture_output=True, text=True, timeout=30)
        report = json.loads(run.stdout)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')

    def test_coherent_memory_and_inventory_complete(self):
        code, report = self.scan()
        self.assertEqual(code, 0)
        self.assertEqual(report['findings'], [])
        self.assertIn('task_objects=2', report['detectors'][0]['note'])

    def test_unlisted_object_is_an_observation_with_identity_binding(self):
        self.inventory_rows([(11, 100, 42, 0x1100), (22, 200, 42, 0x1200)])
        code, report = self.scan()
        self.assertEqual(code, 0)
        self.assertEqual([f['severity'] for f in report['findings']], ['MEDIUM'])
        self.assertIn('corroborates', report['findings'][0]['title'])
        self.assertIn('unverified', report['detectors'][0]['note'])

    def test_reverse_inventory_disagreement_is_observed(self):
        self.task(0x1000, 0, 0, 0x1100, 0x1200, 0x6000, 0x7000)
        self.task(0x1100, 11, 100, 0x1200, 0x1000, 0x6100, 0x7100)
        self.task(0x1200, 22, 200, 0x1000, 0x1100, 0x6200, 0x7200)
        self.write_elf()
        code, report = self.scan()
        self.assertEqual(code, 0)
        self.assertEqual([f['severity'] for f in report['findings']], ['MEDIUM'])
        self.assertIn('absent', report['findings'][0]['title'])

    def test_acquisition_mismatch_stops_comparison(self):
        code, report = self.scan(acquisition='other-capture')
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_pid_reuse_does_not_produce_rootkit_verdict(self):
        self.inventory_rows([(11, 99, 42, 0x1100)])
        code, report = self.scan()
        self.assertEqual(code, 1)
        self.assertTrue(all(f['severity'] in ['INFO', 'MEDIUM'] for f in report['findings']))

    def test_thread_inventory_is_rejected(self):
        self.inventory.write_text(self.inventory.read_text().replace('process 11 11', 'process 12 11'))
        code, report = self.scan()
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_duplicate_inventory_identity_is_rejected(self):
        self.inventory_rows([(11, 100, 42, 0x1100), (11, 100, 42, 0x1100)])
        code, report = self.scan()
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_invalid_inventory_numbers_are_rejected(self):
        original = self.inventory.read_text()
        for value in ['-1', '184467440737095516161', '11junk']:
            self.inventory.write_text(original.replace('process 11 11', f'process {value} 11'))
            code, report = self.scan()
            self.assertEqual(code, 1)
            self.assertEqual(report['findings'], [])

    def test_missing_inventory_limits_scope(self):
        code, report = self.scan(inventory=False)
        self.assertEqual(code, 1)
        self.assertIn('validated 2', report['detectors'][0]['note'])

    def test_broken_task_links_fail_with_structural_finding(self):
        struct.pack_into('<Q', self.data, 0x1108, BASE + 0x1200)
        self.write_elf()
        code, report = self.scan()
        self.assertEqual(code, 3)
        self.assertEqual(report['findings'][0]['severity'], 'HIGH')
        self.assertIn('links', report['findings'][0]['title'])

    def test_task_and_pid_object_identity_disagreement_is_flagged(self):
        struct.pack_into('<I', self.data, 0x1110, 12)
        self.write_elf()
        code, report = self.scan()
        self.assertEqual(code, 3)
        self.assertIn('PID object identities', report['findings'][0]['title'])
        self.assertEqual(report['findings'][0]['severity'], 'HIGH')

    def test_root_and_shared_credentials_are_legitimate(self):
        struct.pack_into('<QQ', self.data, 0x1128, BASE + 0x7000, BASE + 0x7000)
        self.write_elf()
        code, report = self.scan('dkom_credential_integrity', inventory=False)
        self.assertEqual(code, 0)
        self.assertEqual(report['findings'], [])

    def test_legitimate_credential_override_is_accepted(self):
        struct.pack_into('<Q', self.data, 0x1130, BASE + 0x7200)
        self.write_elf()
        code, report = self.scan('dkom_credential_integrity', inventory=False)
        self.assertEqual(code, 0)
        self.assertEqual(report['findings'], [])

    def test_referenced_zero_usage_credentials_are_flagged(self):
        struct.pack_into('<I', self.data, 0x7100, 0)
        self.write_elf()
        code, report = self.scan('dkom_credential_integrity', inventory=False)
        self.assertEqual(code, 2)
        self.assertEqual(report['findings'][0]['severity'], 'HIGH')

    def test_unreadable_credentials_degrade_coverage(self):
        struct.pack_into('<Q', self.data, 0x1128, BASE + 0x9000)
        self.write_elf()
        code, report = self.scan('dkom_credential_integrity', inventory=False)
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_unmapped_credential_namespace_degrades(self):
        struct.pack_into('<Q', self.data, 0x7110, BASE + 0x9000)
        self.write_elf()
        code, report = self.scan('dkom_credential_integrity', inventory=False)
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_nested_pid_namespace_with_variable_tail_array(self):
        self.btf.write_bytes(task_btf(array_count=1))
        self.task(0x1100, 11, 100, 0x1000, 0x1000, 0x6100, 0x7100, level=1)
        self.inventory_rows([(11, 100, 84, 0x1100)])
        self.write_elf()
        code, report = self.scan()
        self.assertEqual(code, 0)
        self.assertEqual(report['findings'], [])

    def test_missing_typed_member_degrades(self):
        self.btf.write_bytes(self.btf.read_bytes().replace(b'start_boottime\0', b'start_bootxxxx\0'))
        code, report = self.scan()
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_lime_page_tables_translate_dynamic_kernel_objects(self):
        self.write_lime()
        code, report = self.scan(root=0x1000)
        self.assertEqual(code, 0)
        self.assertEqual(report['findings'], [])

    def test_lime_without_translation_is_incomplete(self):
        self.write_lime()
        code, report = self.scan()
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_lime_one_gib_page_translation(self):
        ram = bytearray(0x12000)
        ram[:len(self.data)] = self.data
        struct.pack_into('<Q', ram, 0x10000 + ((BASE >> 39) & 511) * 8, 0x11003)
        struct.pack_into('<Q', ram, 0x11000 + ((BASE >> 30) & 511) * 8, 0x83)
        self.dump.write_bytes(struct.pack('<IIQQ8s', 0x4c694d45, 1, 0, len(ram) - 1, b'\0' * 8) + ram)
        code, report = self.scan(root=0x10000)
        self.assertEqual(code, 0)
        self.assertEqual(report['findings'], [])

    def test_lime_reserved_huge_page_address_bits_are_rejected(self):
        self.write_lime(huge=True)
        raw = bytearray(self.dump.read_bytes())
        struct.pack_into('<Q', raw, 32 + 0x3000 + ((BASE >> 21) & 511) * 8, 0x202083)
        self.dump.write_bytes(raw)
        code, report = self.scan(root=0x1000)
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_lime_large_page_translation(self):
        self.write_lime(huge=True)
        code, report = self.scan(root=0x1000)
        self.assertEqual(code, 0)
        self.assertEqual(report['findings'], [])

    def test_page_boundary_task_reads(self):
        self.task(0x1000, 0, 0, 0x1ff8, 0x1ff8, 0x6000, 0x7000)
        self.task(0x1ff8, 11, 100, 0x1000, 0x1000, 0x6100, 0x7100)
        self.inventory_rows([(11, 100, 42, 0x1ff8)])
        self.write_lime()
        code, report = self.scan(root=0x1000)
        self.assertEqual(code, 0)
        self.assertEqual(report['findings'], [])

    def module_graph(self, empty=False):
        with self.ks.open('a') as stream:
            stream.write(f'{BASE+0x4000:016x} D modules\n')
        target = 0x4000 if empty else 0x4100
        struct.pack_into('<QQ', self.data, 0x4000, BASE + target, BASE + target)
        struct.pack_into('<QQ', self.data, 0x4100, BASE + 0x4000, BASE + 0x4000)
        self.data[0x4110:0x4120] = b'fixture_module\0'.ljust(16, b'\0')
        self.write_elf()

    def test_module_structural_graph_completes(self):
        self.module_graph()
        code, report = self.scan('dkom_module_integrity', inventory=False)
        self.assertEqual(code, 0)
        self.assertEqual(report['findings'], [])
        self.assertIn('module_objects=1', report['detectors'][0]['note'])

    def test_empty_module_graph_has_a_validated_root(self):
        self.module_graph(empty=True)
        code, report = self.scan('dkom_module_integrity', inventory=False)
        self.assertEqual(code, 0)
        self.assertEqual(report['findings'], [])
        self.assertIn('module_objects=0', report['detectors'][0]['note'])

    def test_broken_module_list_is_incomplete_with_alert(self):
        self.module_graph()
        struct.pack_into('<Q', self.data, 0x4108, BASE + 0x4200)
        self.write_elf()
        code, report = self.scan('dkom_module_integrity', inventory=False)
        self.assertEqual(code, 3)
        self.assertEqual(report['findings'][0]['severity'], 'HIGH')

    def test_module_name_cannot_exceed_typed_object(self):
        self.module_graph()
        self.data[0x4110:0x4120] = b'x' * 16
        self.write_elf()
        code, report = self.scan('dkom_module_integrity', inventory=False)
        self.assertEqual(code, 3)
        self.assertIn('typed object bounds', report['findings'][0]['title'])

    def test_overlapping_elf_physical_mappings_are_rejected(self):
        self.write_lime()
        ram = self.dump.read_bytes()[32:]
        ident = b'\x7fELF' + bytes([2, 1, 1]) + bytes(9)
        header = struct.pack('<16sHHIQQQIHHHHHH', ident, 4, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
        first = struct.pack('<IIQQQQQQ', 1, 7, 0x1000, 0, 0, len(ram), len(ram), 0x1000)
        second = struct.pack('<IIQQQQQQ', 1, 7, 0x1000 + len(ram), 0, 0, len(ram), len(ram), 0x1000)
        self.dump.write_bytes((header + first + second).ljust(0x1000, b'\0') + ram + ram)
        code, report = self.scan(root=0x1000)
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_wrong_page_table_root_does_not_report_clean(self):
        self.write_lime()
        code, report = self.scan(root=0x7000)
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
