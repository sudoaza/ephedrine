"""Native TPM quote verification using ephemeral OpenSSL-generated fixture keys."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from support import REPO, build_scanner


def command(args):
    result = subprocess.run([str(x) for x in args], capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace'))
    return result.stdout


def tpmb(data):
    return struct.pack('>H', len(data)) + data


def der_integers(raw):
    def tlv(data, offset):
        tag = data[offset]
        length = data[offset + 1]
        offset += 2
        if length & 128:
            count = length & 127
            length = int.from_bytes(data[offset:offset + count], 'big')
            offset += count
        return tag, data[offset:offset + length], offset + length
    tag, sequence, end = tlv(raw, 0)
    assert tag == 0x30 and end == len(raw)
    tag, r, end = tlv(sequence, 0)
    assert tag == 2
    tag, s, end = tlv(sequence, end)
    assert tag == 2 and end == len(sequence)
    return r.lstrip(b'\0') or b'\0', s.lstrip(b'\0') or b'\0'


class TPMQuote(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (REPO / 'build').mkdir(exist_ok=True)
        cls.temp = tempfile.TemporaryDirectory(prefix='native-tpm-', dir=REPO / 'build')
        cls.root = Path(cls.temp.name)
        cls.cli = build_scanner(cls.root / 'build')
        cls.keys = {}
        for kind in ['rsa', 'ec', 'other_rsa']:
            key = cls.root / (kind + '.pem')
            public = cls.root / (kind + '.pub')
            if kind == 'ec':
                command(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-out', key])
            else:
                command(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', key])
            command(['openssl', 'pkey', '-in', key, '-pubout', '-out', public])
            cls.keys[kind] = (key, public)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix='case-', dir=self.root)
        self.addCleanup(self.case.cleanup)
        self.files = Path(self.case.name)
        self.quote = self.files / 'quote.bin'
        self.signature = self.files / 'signature.bin'
        self.pcrs = self.files / 'pcrs.tsv'
        self.policy = self.files / 'policy.tsv'
        self.nonce = bytes.fromhex('11' * 32)
        self.values = {0: bytes(range(32)), 7: b'\x55' * 32}
        self.mask = 0x81
        self.key_kind = 'rsa'
        self.make_quote()
        self.pcrs.write_text(self.pcr_text(self.values))
        self.policy.write_text(self.policy_text(self.values))

    @staticmethod
    def pcr_text(values):
        return 'EPH_TPM_PCRS_V1\n' + ''.join(f'sha256\t{index}\t{value.hex()}\n' for index, value in values.items())

    @staticmethod
    def policy_text(values):
        mask = sum(1 << i for i in values)
        return f'EPH_TPM_POLICY_V1\nselection\t{mask:06x}\n' + ''.join(f'sha256\t{i}\t{value.hex()}\n' for i, value in values.items())

    def make_quote(self, scheme='rsa', wrapped=False, nonce=None, mask=None, values=None, safe=True):
        nonce = self.nonce if nonce is None else nonce
        mask = self.mask if mask is None else mask
        values = self.values if values is None else values
        raw = struct.pack('>IH', 0xff544347, 0x8018)
        raw += tpmb(b'\0\x0b' + b'\x77' * 32)
        raw += tpmb(nonce)
        raw += struct.pack('>QIIBQ', 12345, 1, 1, int(safe), 123)
        raw += struct.pack('>IHB', 1, 0x000b, 3) + mask.to_bytes(3, 'little')
        raw += tpmb(hashlib.sha256(b''.join(values[i] for i in sorted(values) if mask & (1 << i))).digest())
        self.quote.write_bytes(raw)
        kind = 'ec' if scheme == 'ec' else 'rsa'
        key, _ = self.keys[kind]
        signed = self.files / 'signature.raw'
        args = ['openssl', 'dgst', '-sha256', '-sign', key, '-out', signed]
        if scheme == 'pss':
            args += ['-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:32', '-sigopt', 'rsa_mgf1_md:sha256']
        command([*args, self.quote])
        signature = signed.read_bytes()
        if scheme == 'ec':
            r, s = der_integers(signature)
            wire = struct.pack('>HH', 0x0018, 0x000b) + tpmb(r) + tpmb(s)
        else:
            wire = struct.pack('>HH', 0x0016 if scheme == 'pss' else 0x0014, 0x000b) + tpmb(signature)
        self.signature.write_bytes(wire)
        if wrapped:
            self.quote.write_bytes(tpmb(raw))
        self.key_kind = kind

    def scan(self, nonce=None, public=None, extras=(), supplied=True, engine=False, environment=None):
        args = [self.cli, '--json', *(['-e', 'evidence'] if engine else ['-d', 'ev_tpm_quote'])]
        if supplied:
            args += ['--tpm-quote', self.quote, '--tpm-signature', self.signature,
                '--tpm-ak', public or self.keys[self.key_kind][1], '--tpm-pcrs', self.pcrs,
                '--tpm-policy', self.policy, '--tpm-nonce', self.nonce.hex() if nonce is None else nonce]
        args += list(extras)
        run = subprocess.run([str(x) for x in args], env={**os.environ, 'EPH_TEST_ROOT': str(self.files), **(environment or {})}, capture_output=True, text=True, timeout=30)
        self.assertTrue(run.stdout, run.stderr)
        return run.returncode, json.loads(run.stdout)

    def assert_verified(self, scheme):
        code, report = self.scan()
        self.assertEqual(code, 0, report)
        result = report['detectors'][0]
        self.assertEqual(result['verification'], 'quote_and_policy_verified')
        self.assertIn(scheme, result['note'])
        self.assertIn('AK_SPKI_SHA256=', result['note'])
        self.assertEqual(report['findings'], [])

    def test_rsassa_sha256_quote(self):
        self.assert_verified('RSASSA_SHA256')

    def test_evidence_engine_with_only_native_quote_skips_other_modes(self):
        code, report = self.scan(engine=True)
        self.assertEqual(code, 0, report)
        self.assertTrue(report['complete'])
        native = next(d for d in report['detectors'] if d['id'] == 'ev_tpm_quote')
        self.assertEqual(native['verification'], 'quote_and_policy_verified')
        others = [d for d in report['detectors'] if d['id'] != 'ev_tpm_quote']
        self.assertTrue(others)
        self.assertTrue(all(d['status'] == 'SKIPPED' for d in others))
        self.assertEqual(report['metadata_scope'], 'native_quote')
        self.assertEqual(report['source'], str(self.quote))

    def test_openssl_config_cannot_disable_native_provider(self):
        config = self.files / 'null-provider.cnf'
        config.write_text('openssl_conf = init\n[init]\nproviders = providers\n[providers]\nnull = null_provider\n[null_provider]\nactivate = 1\n')
        environment = {'OPENSSL_CONF': str(config), 'OPENSSL_MODULES': str(self.files / 'no-modules')}
        control = subprocess.run(['openssl', 'dgst', '-sha256', str(self.quote)], env={**os.environ, **environment}, capture_output=True, timeout=30)
        self.assertNotEqual(control.returncode, 0, 'Fixture must disable the ordinary CLI default provider')
        code, report = self.scan(environment=environment)
        self.assertEqual(code, 0, report)
        self.assertEqual(report['detectors'][0]['verification'], 'quote_and_policy_verified')

    def test_rsapss_sha256_quote(self):
        self.make_quote(scheme='pss')
        self.assert_verified('RSAPSS_SHA256')

    def test_ecdsa_sha256_quote(self):
        self.make_quote(scheme='ec')
        self.assert_verified('ECDSA_SHA256')

    def test_exact_tpm2b_wrapper(self):
        self.make_quote(wrapped=True)
        self.assert_verified('RSASSA_SHA256')

    def test_clock_safe_zero_is_signed_metadata_not_nonce_failure(self):
        self.make_quote(safe=False)
        code, report = self.scan()
        self.assertEqual(code, 0)
        self.assertIn('clock_safe=no', report['detectors'][0]['note'])

    def test_selected_pcr_order_is_canonical_ascending(self):
        self.pcrs.write_text(self.pcr_text({7: self.values[7], 0: self.values[0]}))
        self.assert_verified('RSASSA_SHA256')

    def test_nonce_binding_rejects_replayed_challenge(self):
        code, report = self.scan(nonce='22' * 32)
        self.assertEqual(code, 3)
        self.assertIn('qualifyingData', report['findings'][0]['detail'])

    def test_tampered_signature(self):
        raw = bytearray(self.signature.read_bytes())
        raw[-1] ^= 1
        self.signature.write_bytes(raw)
        code, report = self.scan()
        self.assertEqual(code, 3)
        self.assertEqual(report['findings'][0]['severity'], 'HIGH')

    def test_tampered_signed_quote(self):
        raw = bytearray(self.quote.read_bytes())
        raw[82] ^= 1  # clock byte, preserving all field bounds
        self.quote.write_bytes(raw)
        code, report = self.scan()
        self.assertEqual(code, 3)
        self.assertIn('signature', report['detectors'][0]['note'])

    def test_enrolled_wrong_ak_key_rejected(self):
        code, report = self.scan(public=self.keys['other_rsa'][1])
        self.assertEqual(code, 3)
        self.assertEqual(report['findings'][0]['severity'], 'HIGH')

    def test_signature_scheme_and_ak_type_must_match(self):
        code, report = self.scan(public=self.keys['ec'][1])
        self.assertEqual(code, 3)
        self.assertEqual(report['findings'][0]['severity'], 'HIGH')

    def test_pcr_values_are_bound_to_signed_digest(self):
        self.pcrs.write_text(self.pcr_text({0: b'\x99' * 32, 7: self.values[7]}))
        code, report = self.scan()
        self.assertEqual(code, 3)
        self.assertIn('signed quote digest', report['findings'][0]['detail'])

    def test_policy_pcr_value_mismatch(self):
        self.policy.write_text(self.policy_text({0: b'\x99' * 32, 7: self.values[7]}))
        code, report = self.scan()
        self.assertEqual(code, 3)
        self.assertIn('enrolled policy', report['findings'][0]['detail'])

    def test_policy_requires_exact_quote_selection(self):
        self.policy.write_text(self.policy_text({0: self.values[0]}))
        code, report = self.scan()
        self.assertEqual(code, 3)
        self.assertIn('selection', report['findings'][0]['detail'])

    def test_missing_or_extra_pcr_values_rejected(self):
        for values in [{0: self.values[0]}, {**self.values, 1: b'\x33' * 32}]:
            self.pcrs.write_text(self.pcr_text(values))
            code, report = self.scan()
            self.assertEqual(code, 1)
            self.assertEqual(report['findings'], [])

    def test_duplicate_pcr_values_rejected(self):
        self.pcrs.write_text(self.pcrs.read_text() + f'sha256\t0\t{self.values[0].hex()}\n')
        code, report = self.scan()
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_empty_or_inconsistent_policy_rejected(self):
        for text in ['', 'EPH_TPM_POLICY_V1\nselection\t000000\n', self.policy_text(self.values).replace('000081', '000001')]:
            self.policy.write_text(text)
            code, report = self.scan()
            self.assertEqual(code, 1)
            self.assertEqual(report['findings'], [])

    def test_binary_encodings_reject_trailing_bytes(self):
        for path in [self.quote, self.signature]:
            original = path.read_bytes()
            path.write_bytes(original + b'\0')
            code, report = self.scan()
            self.assertEqual(code, 1)
            self.assertEqual(report['findings'], [])
            path.write_bytes(original)

    def test_quote_prefixes_are_bounded(self):
        original = self.quote.read_bytes()
        for size in [0, 1, 4, 6, 8, 42, 75, len(original) - 1]:
            self.quote.write_bytes(original[:size])
            code, report = self.scan()
            self.assertEqual(code, 1)
            self.assertEqual(report['findings'], [])

    def test_quote_magic_type_and_wrapper_must_be_valid(self):
        original = self.quote.read_bytes()
        for raw in [b'\0' + original[1:], original[:4] + b'\x80\x17' + original[6:], struct.pack('>H', len(original) + 1) + original]:
            self.quote.write_bytes(raw)
            code, report = self.scan()
            self.assertEqual(code, 1)
            self.assertEqual(report['findings'], [])

    def test_unsupported_signature_bank_and_oversize_component_rejected(self):
        original = self.signature.read_bytes()
        for raw in [original[:2] + b'\0\x04' + original[4:], b'\0\x18\0\x0b\xff\xff' + original[6:], b'\0\x18\0\x0b\0\0\0\0']:
            self.signature.write_bytes(raw)
            code, report = self.scan()
            self.assertEqual(code, 1)
            self.assertEqual(report['findings'], [])

    def test_empty_pem_and_extra_keys_are_rejected(self):
        pin = self.files / 'pin.pem'
        for raw in [b'', self.keys['rsa'][1].read_bytes() + self.keys['other_rsa'][1].read_bytes()]:
            pin.write_bytes(raw)
            code, report = self.scan(public=pin)
            self.assertEqual(code, 1)
            self.assertEqual(report['findings'], [])

    def test_pcr_text_requires_canonical_line_boundaries(self):
        original = self.pcrs.read_bytes()
        for raw in [original[:-1], b'\n' + original, original + b'\n', original.replace(b'\n', b'\r\n'), original + b'\0']:
            self.pcrs.write_bytes(raw)
            code, report = self.scan()
            self.assertEqual(code, 1)
            self.assertEqual(report['findings'], [])

    def test_partial_input_configuration_is_incomplete(self):
        code, report = self.scan(supplied=False, extras=['--tpm-quote', self.quote])
        self.assertEqual(code, 1)
        self.assertEqual(report['findings'], [])

    def test_explicit_missing_evidence_is_incomplete(self):
        code, report = self.scan(supplied=False)
        self.assertEqual(code, 1)
        self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')

    def test_default_unconfigured_detector_skips(self):
        run = subprocess.run([str(self.cli), '--json'], capture_output=True, text=True, timeout=30, env={**os.environ, 'EPH_TEST_ROOT': str(self.files)})
        report = json.loads(run.stdout)
        result = next(d for d in report['detectors'] if d['id'] == 'ev_tpm_quote')
        self.assertEqual(result['status'], 'SKIPPED')


if __name__ == '__main__':
    unittest.main(verbosity=2)
