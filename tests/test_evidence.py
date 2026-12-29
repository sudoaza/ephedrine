"""Signed verifier statement tests using temporary RSA/EC keys and benign data."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

from support import REPO, build_scanner


@unittest.skipUnless(Path('/usr/bin/openssl').is_file(), 'optional evidence integration requires OpenSSL')
class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (REPO / 'build').mkdir(exist_ok=True)
        cls.temp = tempfile.TemporaryDirectory(prefix='evidence-', dir=REPO / 'build')
        cls.root = Path(cls.temp.name)
        cls.cli = build_scanner(cls.root)
        cls.keys = {}
        for kind, args in [('ec', ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:prime256v1']),
                           ('rsa', ['-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048'])]:
            private = cls.root / (kind + '.pem')
            public = cls.root / (kind + '.pub')
            cls.openssl('genpkey', *args, '-out', private)
            cls.openssl('pkey', '-in', private, '-pubout', '-out', public)
            cls.keys[kind] = (private, public)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @staticmethod
    def openssl(*args):
        run = subprocess.run(['/usr/bin/openssl', *map(str, args)], capture_output=True, timeout=30)
        if run.returncode:
            raise RuntimeError(run.stderr.decode(errors='replace'))
        return run

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix='case-', dir=self.root)
        self.addCleanup(self.case.cleanup)
        self.files = Path(self.case.name)
        for part in ['proc', 'sys', 'etc']:
            (self.files / part).mkdir()
        self.env = {**os.environ, 'EPH_TEST_ROOT': str(self.files)}
        self.now = int(time.time())
        self.nonce = 'a4' * 32
        self.receipt = self.files / 'receipt.tsv'
        self.signature = self.files / 'receipt.sig'

    def fields(self, scope='boot', **overrides):
        fields = dict(version='1', device='device-a', policy='approved-policy-v1', nonce=self.nonce,
                      issued=str(self.now), expires=str(self.now + 120), scope=scope, verdict='pass',
                      acquisition_id='acquisition-a', boot_id='boot-a', evidence_sha256='17' * 32)
        if scope == 'telemetry':
            fields.update(seq_first='1', seq_last='10', events='10', lost='0', heartbeat=str(self.now))
        fields.update({key: str(value) for key, value in overrides.items()})
        return fields

    def write(self, fields=None, raw=None, kind='ec'):
        if raw is None:
            raw = ''.join(f'{key}\t{value}\n' for key, value in (fields or self.fields()).items()).encode()
        self.receipt.write_bytes(raw)
        self.openssl('dgst', '-sha256', '-sign', self.keys[kind][0], '-out', self.signature, self.receipt)

    def scan(self, *extra, kind='ec', configured=True):
        args = [self.cli, '--json', '-d', 'ev_signed_receipt']
        if configured:
            args += ['--evidence', self.receipt, '--evidence-signature', self.signature,
                     '--evidence-key', self.keys[kind][1], '--expected-device', 'device-a',
                     '--expected-policy', 'approved-policy-v1', '--expected-nonce', self.nonce]
        args += list(extra)
        run = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=30, env=self.env)
        report = json.loads(run.stdout) if run.stdout else None
        return run, report

    def assert_rejected(self, run, report):
        self.assertNotEqual(run.returncode, 0, run.stderr)
        self.assertFalse(report['complete'])
        self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')

    def test_valid_ec_and_rsa_receipts(self):
        for kind in ['ec', 'rsa']:
            self.write(kind=kind)
            run, report = self.scan(kind=kind)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertTrue(report['complete'])
            self.assertEqual(report['metadata_scope'], 'external_statement')
            self.assertEqual(report['source'], str(self.receipt))
            self.assertEqual(report['kernel'], 'external verifier statement')
            self.assertEqual(report['detectors'][0]['verification'], 'signature_verified')
            self.assertEqual(report['detectors'][0]['observed_at'], self.now)
            self.assertIn('scope=boot', report['detectors'][0]['coverage'])

    def test_valid_statement_scope_maps_failure(self):
        for scope, technique in [('boot', 'T16'), ('firmware', 'T17'), ('hypervisor', 'T18'), ('telemetry', 'T15')]:
            self.write(self.fields(scope, verdict='fail'))
            run, report = self.scan()
            self.assertEqual(run.returncode, 2, scope)
            self.assertEqual(report['findings'][0]['technique'], technique)
            self.assertEqual(report['findings'][0]['severity'], 'HIGH')
            self.assertIn('verifier', report['findings'][0]['title'])

    def test_unknown_verdict_is_incomplete(self):
        self.write(self.fields(verdict='unknown'))
        self.assert_rejected(*self.scan())

    def test_tampered_receipt_is_not_authenticated(self):
        self.write()
        self.receipt.write_bytes(self.receipt.read_bytes().replace(b'pass', b'fail'))
        run, report = self.scan()
        self.assert_rejected(run, report)
        self.assertEqual(report['detectors'][0]['verification'], 'unverified')
        self.assertEqual(report['findings'], [])

    def test_wrong_pinned_key_is_rejected(self):
        self.write(kind='ec')
        self.assert_rejected(*self.scan(kind='rsa'))

    def test_missing_signature_cannot_be_a_success(self):
        self.write()
        self.signature.unlink()
        self.assert_rejected(*self.scan())

    def test_binding_and_freshness_failures(self):
        cases = [dict(device='other-device'), dict(policy='other-policy'), dict(nonce='b3' * 32),
                 dict(issued=self.now - 1000, expires=self.now + 30), dict(issued=self.now + 3600, expires=self.now + 3700),
                 dict(expires=self.now - 1), dict(expires=self.now + 3600)]
        for fields in cases:
            self.write(self.fields(**fields))
            run, report = self.scan()
            self.assert_rejected(run, report)
            self.assertNotEqual(report['detectors'][0]['verification'], 'signature_verified')

    def test_acquisition_binding(self):
        self.write()
        self.assert_rejected(*self.scan('--acquisition-id', 'another-acquisition'))
        run, _ = self.scan('--acquisition-id', 'acquisition-a')
        self.assertEqual(run.returncode, 0)

    def test_artifact_digest_matches_signed_acquisition(self):
        artifact = self.files / 'capture.bin'
        artifact.write_bytes(b'benign acquisition contents\0\xff')
        self.write(self.fields(evidence_sha256=hashlib.sha256(artifact.read_bytes()).hexdigest()))
        run, report = self.scan('--evidence-artifact', artifact)
        self.assertEqual(run.returncode, 0)
        self.assertEqual(report['detectors'][0]['verification'], 'signature_verified')
        self.assertIn('artifact_check=required', report['detectors'][0]['coverage'])

    def test_artifact_mismatch_cannot_accept_passing_statement(self):
        artifact = self.files / 'capture.bin'
        artifact.write_bytes(b'actual acquisition')
        self.write(self.fields(evidence_sha256=hashlib.sha256(b'different acquisition').hexdigest()))
        run, report = self.scan('--evidence-artifact', artifact)
        self.assert_rejected(run, report)
        self.assertEqual(report['detectors'][0]['verification'], 'signature_valid_artifact_mismatch')
        self.assertEqual(report['findings'], [])

    def test_artifact_unavailable_is_incomplete(self):
        self.write()
        run, report = self.scan('--evidence-artifact', self.files / 'missing-capture.bin')
        self.assert_rejected(run, report)
        self.assertEqual(report['detectors'][0]['verification'], 'signature_valid_artifact_unavailable')

    def test_zero_receipt_lifetime_is_rejected(self):
        # A future issuance inside the permitted skew must still have a positive lifetime.
        self.write(self.fields(issued=self.now + 20, expires=self.now + 20))
        self.assert_rejected(*self.scan())

    def test_long_identities_preserve_full_digest_and_scope(self):
        device = 'device-' + 'd' * 120
        policy = 'policy-' + 'p' * 120
        acquisition = 'acq-' + 'a' * 123
        boot = 'boot-' + 'b' * 122
        self.write(self.fields(device=device, policy=policy, acquisition_id=acquisition, boot_id=boot))
        run, report = self.scan('--expected-device', device, '--expected-policy', policy, '--acquisition-id', acquisition)
        self.assertEqual(run.returncode, 0)
        coverage = report['detectors'][0]['coverage']
        self.assertTrue(coverage.startswith('scope=boot digest=' + '17' * 32))
        for value in [device, policy, acquisition, boot]:
            self.assertIn(value, coverage)

    def test_strict_schema_rejects_signed_malformed_payloads(self):
        valid = ''.join(f'{key}\t{value}\n' for key, value in self.fields().items()).encode()
        samples = [valid + b'version\t1\n', valid + b'unknown_field\tyes\n', valid + b'\n', valid[:-1],
                   valid.replace(b'version\t1', b'version\t2'), valid.replace(b'issued\t', b'issued\t-'),
                   valid.replace(b'device-a', b'device-a\0'), valid.replace(b'device-a', b'device-a\tother'),
                   valid.replace(b'17' * 32, b'gg' * 32), valid.replace(b'scope\tboot', b'scope\tall'),
                   valid + b'lost\t0\n', valid.replace(b'nonce\t' + self.nonce.encode(), b'nonce\tshort')]
        for raw in samples:
            self.write(raw=raw)
            self.assert_rejected(*self.scan())

    def test_healthy_telemetry_window(self):
        self.write(self.fields('telemetry'))
        run, report = self.scan()
        self.assertEqual(run.returncode, 0)
        self.assertEqual(report['findings'], [])

    def test_loss_or_discontinuity_is_explicit(self):
        for change in [dict(lost=2), dict(events=8)]:
            self.write(self.fields('telemetry', **change))
            run, report = self.scan()
            self.assert_rejected(run, report)
            self.assertEqual(report['findings'][0]['technique'], 'T15')
            self.assertEqual(report['findings'][0]['severity'], 'MEDIUM')
            self.assertEqual(report['detectors'][0]['verification'], 'signature_verified')

    def test_invalid_or_stale_telemetry_window(self):
        for change in [dict(seq_first=10, seq_last=1), dict(events=11), dict(heartbeat=self.now - 1000),
                       dict(heartbeat=self.now + 100), dict(events=0), dict(seq_last=2**64), dict(lost='no')]:
            self.write(self.fields('telemetry', **change))
            self.assert_rejected(*self.scan())

    def test_empty_healthy_telemetry_window(self):
        self.write(self.fields('telemetry', seq_first=0, seq_last=0, events=0))
        run, report = self.scan()
        self.assertEqual(run.returncode, 0)
        self.assertTrue(report['complete'])

    def test_explicit_unconfigured_detector_is_incomplete(self):
        run, report = self.scan(configured=False)
        self.assert_rejected(run, report)

    def test_key_signature_and_receipt_symlinks_are_rejected(self):
        self.write()
        for path in [self.receipt, self.signature]:
            destination = path.with_suffix(path.suffix + '.real')
            shutil.copyfile(path, destination)
            original = path.read_bytes()
            path.unlink()
            path.symlink_to(destination)
            self.assert_rejected(*self.scan())
            path.unlink()
            path.write_bytes(original)
        key_link = self.files / 'key-link.pub'
        key_link.symlink_to(self.keys['ec'][1])
        self.assert_rejected(*self.scan('--evidence-key', key_link))

    def test_oversized_signed_payload_is_rejected(self):
        self.write(raw=b'x' * 17000)
        self.assert_rejected(*self.scan())


if __name__ == '__main__':
    unittest.main(verbosity=2)
