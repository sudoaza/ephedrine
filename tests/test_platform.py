#!/usr/bin/env python3
"""Platform collectors tested using fixture roots and acquisition artifacts."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from support import build_scanner

REPO = Path(__file__).resolve().parents[1]
EFI_GUID = '8be4df61-93ca-11d2-aa0d-00e098032b8c'


class PlatformTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (REPO / 'build').mkdir(exist_ok=True)
        cls.build = tempfile.TemporaryDirectory(prefix='platform-tests-', dir=REPO / 'build')
        cls.cli = build_scanner(Path(cls.build.name))

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix='case-', dir=self.build.name)
        self.root = Path(self.case.name)
        self.addCleanup(self.case.cleanup)
        for directory in ['proc', 'sys', 'etc']:
            (self.root / directory).mkdir()
        self.env = {**os.environ, 'EPH_TEST_ROOT': str(self.root)}

    def write(self, path, value):
        destination = self.root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(value, bytes):
            destination.write_bytes(value)
        else:
            destination.write_text(value)
        return destination

    def scan(self, detector, *args, verbose=False):
        command = [str(self.cli), '--json', '-d', detector]
        if verbose:
            command.append('--verbose')
        command += [str(arg) for arg in args]
        run = subprocess.run(command, env=self.env, capture_output=True, text=True, timeout=15)
        self.assertTrue(run.stdout, run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual(len(report['detectors']), 1)
        return run.returncode, report, report['detectors'][0]

    def uefi(self, secure=1, setup=0):
        for name, value in [('SecureBoot', secure), ('SetupMode', setup)]:
            self.write(f'sys/firmware/efi/efivars/{name}-{EFI_GUID}', b'\x07\0\0\0' + bytes([value]))

    def test_absent_platform_sources_are_explicitly_skipped(self):
        code, report, result = self.scan('pl_boot_posture')
        self.assertEqual(code, 0)
        self.assertEqual(result['status'], 'SKIPPED')
        self.assertIn('attestation unconfigured', result['note'])
        self.assertIn('No TPM quote', result['coverage'])
        self.assertTrue(result['source'])
        self.assertGreater(result['observed_at'], 0)
        self.assertEqual(report['findings'], [])

    def test_valid_efi_and_readable_tpm_log_are_posture_only(self):
        self.uefi()
        self.write('sys/class/tpm/tpm0/present', '1\n')
        self.write('sys/kernel/security/tpm0/binary_bios_measurements', b'fixture-log')
        self.write('sys/module/module/parameters/sig_enforce', 'Y\n')
        self.write('sys/kernel/security/lockdown', 'none [integrity] confidentiality\n')
        self.write('sys/kernel/security/ima/ascii_runtime_measurements', 'fixture\n')
        code, report, result = self.scan('pl_boot_posture', verbose=True)
        self.assertEqual(code, 0)
        self.assertEqual(result['status'], 'OK')
        self.assertEqual(result['verification'], 'local-observation')
        self.assertIn('readable_event_logs=1', result['note'])
        self.assertTrue(all(finding['severity'] == 'INFO' for finding in report['findings']))
        self.assertTrue(any('No event-log replay' in finding['detail'] for finding in report['findings']))

    def test_disabled_defenses_are_low_posture_findings(self):
        self.uefi(secure=0, setup=1)
        self.write('sys/module/module/parameters/sig_enforce', 'N\n')
        code, report, result = self.scan('pl_boot_posture')
        self.assertEqual(code, 0)
        self.assertEqual(result['status'], 'OK')
        self.assertEqual(len(report['findings']), 3)
        self.assertTrue(all(finding['severity'] == 'LOW' for finding in report['findings']))

    def test_malformed_efi_values_are_degraded(self):
        self.uefi()
        path = self.root / f'sys/firmware/efi/efivars/SecureBoot-{EFI_GUID}'
        for value in [b'', b'\x01', b'\x07\0\0\0\x02', b'\x07\0\0\0\x01extra']:
            path.write_bytes(value)
            code, _, result = self.scan('pl_boot_posture')
            self.assertEqual(code, 1)
            self.assertEqual(result['status'], 'DEGRADED')

    def test_exposed_efi_with_missing_variables_is_degraded(self):
        (self.root / 'sys/firmware/efi').mkdir(parents=True)
        code, _, result = self.scan('pl_boot_posture')
        self.assertEqual(code, 1)
        self.assertEqual(result['status'], 'DEGRADED')

    def test_malformed_security_settings_are_degraded(self):
        self.uefi()
        self.write('sys/module/module/parameters/sig_enforce', 'maybe\n')
        self.write('sys/kernel/security/lockdown', '[unknown] integrity\n')
        code, _, result = self.scan('pl_boot_posture')
        self.assertEqual(code, 1)
        self.assertEqual(result['status'], 'DEGRADED')

    def test_tpm_presence_does_not_imply_attestation(self):
        self.write('sys/class/tpm/tpm0/present', '1\n')
        code, report, result = self.scan('pl_boot_posture', verbose=True)
        self.assertEqual(code, 0)
        self.assertEqual(result['status'], 'OK')
        self.assertIn('readable_event_logs=0', result['note'])
        self.assertIn('attestation unconfigured', result['note'])
        self.assertEqual(report['findings'], [])

    def test_empty_exposed_event_log_is_degraded(self):
        self.write('sys/class/tpm/tpm0/present', '1\n')
        self.write('sys/kernel/security/tpm0/binary_bios_measurements', b'')
        code, _, result = self.scan('pl_boot_posture')
        self.assertEqual(code, 1)
        self.assertEqual(result['status'], 'DEGRADED')

    def test_firmware_versions_do_not_establish_integrity(self):
        self.write('sys/class/dmi/id/bios_version', 'fixture-release-1\n')
        self.write('sys/class/nvme/nvme0/firmware_rev', 'fixture-nvme-2\n')
        code, report, result = self.scan('pl_firmware_integrity', verbose=True)
        self.assertEqual(code, 0)
        self.assertEqual(result['status'], 'SKIPPED')
        self.assertIn('verification unconfigured', result['note'])
        self.assertEqual(len(report['findings']), 2)
        self.assertTrue(all(finding['severity'] == 'INFO' for finding in report['findings']))
        self.assertTrue(all(finding['technique'] == 'T17' for finding in report['findings']))

    def firmware(self, content=b'firmware acquisition fixture'):
        image = self.write('artifact.bin', content)
        baseline = self.write('reference.sha256', hashlib.sha256(content).hexdigest() + '\n')
        return image, baseline

    def test_matching_artifact_is_an_operator_reference_result(self):
        image, baseline = self.firmware()
        code, report, result = self.scan('pl_firmware_integrity', '--firmware-image', image,
            '--firmware-baseline', baseline, '--acquisition-id', 'fixture-capture-1', verbose=True)
        self.assertEqual(code, 0)
        self.assertEqual(result['status'], 'OK')
        self.assertEqual(result['verification'], 'operator-reference-match')
        self.assertIn('match=yes', result['note'])
        self.assertIn('binding to installed firmware are not established', result['coverage'])
        self.assertTrue(all(finding['severity'] == 'INFO' for finding in report['findings']))

    def test_mismatching_artifact_is_reported_without_compromise_claim(self):
        image, baseline = self.firmware()
        image.write_bytes(b'changed firmware acquisition')
        code, report, result = self.scan('pl_firmware_integrity', '--firmware-image', image,
            '--firmware-baseline', baseline)
        self.assertEqual(code, 2)
        self.assertEqual(result['status'], 'OK')
        finding = report['findings'][0]
        self.assertEqual(finding['severity'], 'HIGH')
        self.assertEqual(finding['technique'], 'T17')
        self.assertIn('artifact differs', finding['title'])
        self.assertIn('does not establish installed firmware compromise', finding['detail'])

    def test_incomplete_artifact_configuration_is_degraded(self):
        image, baseline = self.firmware()
        for args in [('--firmware-image', image), ('--firmware-baseline', baseline)]:
            code, _, result = self.scan('pl_firmware_integrity', *args)
            self.assertEqual(code, 1)
            self.assertEqual(result['status'], 'DEGRADED')

    def test_malformed_reference_digest_is_degraded(self):
        image, baseline = self.firmware()
        for value in ['', 'not a digest', 'f' * 63, 'g' * 64, '0' * 64 + ' artifact.bin\n', '0' * 64 + '\0']:
            baseline.write_text(value)
            code, report, result = self.scan('pl_firmware_integrity', '--firmware-image', image,
                '--firmware-baseline', baseline)
            self.assertEqual(code, 1)
            self.assertEqual(result['status'], 'DEGRADED')
            self.assertEqual(report['findings'], [])

    def test_uppercase_reference_with_whitespace_is_accepted(self):
        image, baseline = self.firmware()
        baseline.write_text(' \t' + hashlib.sha256(image.read_bytes()).hexdigest().upper() + '\n')
        code, _, result = self.scan('pl_firmware_integrity', '--firmware-image', image,
            '--firmware-baseline', baseline)
        self.assertEqual(code, 0)
        self.assertEqual(result['verification'], 'operator-reference-match')

    def test_missing_image_is_degraded(self):
        image, baseline = self.firmware()
        image.unlink()
        code, _, result = self.scan('pl_firmware_integrity', '--firmware-image', image,
            '--firmware-baseline', baseline)
        self.assertEqual(code, 1)
        self.assertEqual(result['status'], 'DEGRADED')

    def test_legitimate_virtualization_hints_are_context_only(self):
        self.write('proc/cpuinfo', 'flags : fpu sse hypervisor\n')
        self.write('sys/hypervisor/type', 'xen\n')
        self.write('sys/class/dmi/id/product_name', 'fixture VM\n')
        code, report, result = self.scan('pl_virtualization_context', verbose=True)
        self.assertEqual(code, 0)
        self.assertEqual(result['status'], 'SKIPPED')
        self.assertIn('host integrity attestation is outside this collector', result['note'])
        self.assertTrue(all(finding['severity'] == 'INFO' for finding in report['findings']))
        self.assertTrue(all(finding['technique'] == 'T18' for finding in report['findings']))

    def test_no_virtualization_hint_is_not_a_trusted_host_verdict(self):
        self.write('proc/cpuinfo', 'flags : fpu sse\n')
        code, report, result = self.scan('pl_virtualization_context')
        self.assertEqual(code, 0)
        self.assertEqual(result['status'], 'SKIPPED')
        self.assertIn('absence of hints is not a trusted-host verdict', result['note'])
        self.assertEqual(report['findings'], [])

    def test_unavailable_virtualization_context_is_degraded(self):
        code, _, result = self.scan('pl_virtualization_context')
        self.assertEqual(code, 1)
        self.assertEqual(result['status'], 'DEGRADED')


if __name__ == '__main__':
    unittest.main(verbosity=2)
