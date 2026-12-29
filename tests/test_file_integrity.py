import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from support import REPO, build_scanner


class FileIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (REPO / 'build').mkdir(exist_ok=True)
        cls.temp = tempfile.TemporaryDirectory(prefix='files-', dir=REPO / 'build')
        cls.cli = build_scanner(Path(cls.temp.name) / 'bin')

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.temp_case = tempfile.TemporaryDirectory(dir=self.temp.name)
        self.addCleanup(self.temp_case.cleanup)
        self.root = Path(self.temp_case.name)
        for directory in ['proc', 'sys', 'etc', 'image/etc']:
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        self.env = {**os.environ, 'EPH_TEST_ROOT': str(self.root)}

    def scan(self, *args):
        run = subprocess.run([str(self.cli), '--json', *[str(x) for x in args]], env=self.env,
                             capture_output=True, text=True, timeout=15)
        return run.returncode, json.loads(run.stdout) if run.stdout else None

    def baseline(self, contents, rows=None):
        path = self.root / 'image/etc/test.conf'
        path.write_bytes(contents)
        digest = hashlib.sha256(contents).hexdigest()
        data = rows if rows is not None else f'EPH-BASELINE\t1\n{digest}\t/etc/test.conf\n'.encode()
        manifest = self.root / 'baseline.tsv'
        manifest.write_bytes(data)
        self.args = ['-d', 'fi_file_baseline', '--baseline', manifest,
                     '--baseline-digest', hashlib.sha256(data).hexdigest(),
                     '--filesystem-root', self.root / 'image']
        return path, manifest

    def test_hash_known_answers_and_block_boundaries(self):
        for data in [b'', b'abc', b'a'*55, b'b'*56, b'c'*63, b'd'*64, b'e'*65, b'a'*1000000, bytes(range(256))*300]:
            self.baseline(data)
            code, report = self.scan(*self.args)
            self.assertEqual(code, 0, report)
            self.assertEqual(report['findings'], [])
            self.assertEqual(report['detectors'][0]['verification'], 'operator_pinned_digest')

    def test_nonempty_zero_stat_pseudo_file_cannot_match_empty_hash(self):
        if not Path('/proc/version').exists():
            self.skipTest('Linux procfs unavailable')
        digest = hashlib.sha256(b'').hexdigest()
        self.baseline(b'', f'EPH-BASELINE\t1\n{digest}\t/version\n'.encode())
        code, report = self.scan(*self.args, '--filesystem-root', '/proc')
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_changed_file_is_a_baseline_discrepancy(self):
        path, _ = self.baseline(b'approved')
        path.write_bytes(b'changed')
        code, report = self.scan(*self.args)
        self.assertEqual(code, 2)
        self.assertEqual(report['findings'][0]['technique'], 'T19')

    def test_manifest_digest_binding(self):
        _, manifest = self.baseline(b'approved')
        manifest.write_bytes(manifest.read_bytes().replace(b'test.conf', b'other.conf'))
        code, report = self.scan(*self.args)
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])
        self.assertEqual(report['detectors'][0]['verification'], 'baseline_digest_mismatch')

    def test_explicit_baseline_selection_without_input_is_incomplete(self):
        code, report = self.scan('-d', 'fi_file_baseline')
        self.assertEqual(code, 1)
        self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')

    def test_baseline_cannot_be_ignored_by_offline_or_other_selection(self):
        self.baseline(b'approved')
        code, report = self.scan(*self.args, '-d', 'oob_syscall_table')
        self.assertEqual(code, 1)
        self.assertIsNone(report)

    def test_unpinned_baseline_rejected_before_scan(self):
        _, manifest = self.baseline(b'approved')
        code, _ = self.scan('-d', 'fi_file_baseline', '--baseline', manifest)
        self.assertEqual(code, 1)

    def test_invalid_manifests_do_not_issue_file_verdicts(self):
        digest = hashlib.sha256(b'approved').hexdigest()
        for rows in [b'', b'EPH-BASELINE\t1\n', b'bad\n', b'\nEPH-BASELINE\t1\n' + digest.encode() + b'\t/etc/test.conf\n', f'EPH-BASELINE\t1\n{digest}\t/../etc/test.conf\n'.encode(),
                     f'EPH-BASELINE\t1\n{digest}\t/etc/test.conf\n{digest}\t/etc/test.conf\n'.encode(),
                     f'EPH-BASELINE\t1\n{digest}\t/etc/test.conf\n\n'.encode(),
                     f'EPH-BASELINE\t1\n{digest}\t/etc/test.conf'.encode(),
                     f'EPH-BASELINE\t1\n{digest}\t/etc/test.conf\0\n'.encode()]:
            self.baseline(b'approved', rows)
            code, report = self.scan(*self.args)
            self.assertEqual(code, 1, rows)
            self.assertEqual(report['findings'], [])

    def test_image_symlinks_cannot_escape_selected_root(self):
        path, _ = self.baseline(b'approved')
        outside = self.root / 'outside'
        outside.write_bytes(b'approved')
        path.unlink()
        path.symlink_to(outside)
        code, report = self.scan(*self.args)
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_symlink_directory_cannot_escape_selected_root(self):
        path, _ = self.baseline(b'approved')
        path.unlink()
        path.parent.rmdir()
        path.parent.symlink_to(self.root / 'etc', target_is_directory=True)
        (self.root / 'etc/test.conf').write_bytes(b'approved')
        code, report = self.scan(*self.args)
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_missing_expected_file_reports_reduced_coverage(self):
        path, _ = self.baseline(b'approved')
        path.unlink()
        code, report = self.scan(*self.args)
        self.assertEqual(code, 3)
        self.assertFalse(report['complete'])

    def test_mapping_provenance_preserves_legitimate_jit_context(self):
        pid = self.root / 'proc/123'
        pid.mkdir()
        (pid / 'maps').write_text('1000-2000 r-xp 00000000 00:00 0\n2000-3000 r-xp 00000000 00:00 2 /memfd:jit (deleted)\n')
        code, report = self.scan('-d', 'fi_process_mappings', '--verbose')
        self.assertEqual(code, 0, report)
        self.assertEqual(len(report['findings']), 2)
        self.assertTrue(all(f['severity'] == 'INFO' for f in report['findings']))
        self.assertIn('no memory-content verification', report['detectors'][0]['coverage'])

    def test_no_readable_mapping_inventory_is_incomplete(self):
        code, report = self.scan('-d', 'fi_process_mappings')
        self.assertEqual(code, 1)
        self.assertFalse(report['complete'])


if __name__ == '__main__':
    unittest.main()
