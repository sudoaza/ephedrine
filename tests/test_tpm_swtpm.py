"""TPM2 wire interoperability against an isolated software TPM on loopback TCP."""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from support import REPO, build_scanner


class SwtpmInteroperability(unittest.TestCase):
    TOOLS = [
        'swtpm', 'tpm2_startup', 'tpm2_createprimary', 'tpm2_createak',
        'tpm2_readpublic', 'tpm2_quote', 'tpm2_pcrread', 'tpm2_pcrextend',
        'tpm2_flushcontext',
    ]

    @classmethod
    def setUpClass(cls):
        cls.tools = {name: shutil.which(name) for name in cls.TOOLS}
        missing = [name for name, path in cls.tools.items() if not path]
        if missing:
            message = 'swtpm interoperability tools unavailable: ' + ', '.join(missing)
            if os.environ.get('EPH_REQUIRE_SWTPM') == '1':
                raise RuntimeError(message)
            raise unittest.SkipTest(message)

        (REPO / 'build').mkdir(exist_ok=True)
        cls.temp = tempfile.TemporaryDirectory(prefix='swtpm-interop-', dir=REPO / 'build')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.cli = build_scanner(cls.root / 'build')
        cls.analysis = cls.root / 'analysis'
        for part in ['proc', 'sys', 'etc']:
            (cls.analysis / part).mkdir(parents=True, exist_ok=True)
        state = cls.root / 'state'
        state.mkdir()
        cls.log = (cls.root / 'swtpm.log').open('wb')
        cls.addClassCleanup(cls.log.close)
        cls.process = None
        cls._start_instance(state)
        cls.addClassCleanup(cls._stop_instance)
        cls.env = {
            **os.environ,
            'TPM2TOOLS_TCTI': cls.tcti,
            'EPH_TEST_ROOT': str(cls.analysis),
        }

        cls.tool('tpm2_startup', '-c')
        primary = cls.root / 'primary.ctx'
        ak = cls.root / 'ak.ctx'
        cls.ak_pem = cls.root / 'ak.pem'
        cls.quote = cls.root / 'quote.bin'
        cls.signature = cls.root / 'quote.sig'
        cls.nonce = secrets.token_hex(32)

        # TCG EK credential profile Policy A, matching tpm2-tools createek.
        # createak authorizes its parent through PolicySecret(ENDORSEMENT).
        parent_policy = cls.root / 'endorsement-policy.bin'
        parent_policy.write_bytes(bytes.fromhex(
            '837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa'))
        cls.tool('tpm2_createprimary', '-C', 'e', '-g', 'sha256', '-G', 'rsa2048:aes128cfb',
                 '-L', parent_policy, '-a',
                 'fixedtpm|fixedparent|sensitivedataorigin|adminwithpolicy|restricted|decrypt',
                 '-c', primary)
        cls.tool('tpm2_flushcontext', '-t')
        cls.tool('tpm2_createak', '-C', primary, '-G', 'rsa', '-g', 'sha256', '-s', 'rsassa',
                 '-c', ak, '-u', cls.root / 'ak.pub', '-n', cls.root / 'ak.name')
        cls.tool('tpm2_flushcontext', '-t')
        cls.tool('tpm2_readpublic', '-c', ak, '-f', 'pem', '-o', cls.ak_pem)
        cls.tool('tpm2_flushcontext', '-t')

        # Distinct values make ascending-PCR composite ordering observable.
        # This changes PCR7 only in our own software TPM instance.
        cls.tool('tpm2_pcrextend', '7:sha256=' + '42' * 32)
        read = cls.tool('tpm2_pcrread', 'sha256:0,7')
        cls.pcr_values = cls._parse_pcr_yaml(read.stdout)
        if cls.pcr_values[0] == cls.pcr_values[7]:
            raise RuntimeError('The selected emulator PCRs must differ to validate composite ordering')
        cls.pcrs = cls.root / 'pcrs.tsv'
        cls.policy = cls.root / 'policy.tsv'
        cls.pcrs.write_text(cls.pcr_document(cls.pcr_values))
        cls.policy.write_text(cls.policy_document(cls.pcr_values))
        cls.tool('tpm2_quote', '-c', ak, '-g', 'sha256', '-l', 'sha256:0,7',
                 '-q', cls.nonce, '-m', cls.quote, '-s', cls.signature, '-f', 'tss')
        cls.tool('tpm2_flushcontext', '-t')

    @classmethod
    def _port_pair(cls):
        for _ in range(30):
            first = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            second = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                first.bind(('127.0.0.1', 0))
                port = first.getsockname()[1]
                if port == 65535:
                    continue
                second.bind(('127.0.0.1', port + 1))
                return port
            except OSError:
                continue
            finally:
                first.close()
                second.close()
        raise RuntimeError('Cannot reserve a loopback TCP pair for an isolated swtpm')

    @classmethod
    def _start_instance(cls, state):
        port = cls._port_pair()
        cls.tcti = f'swtpm:host=127.0.0.1,port={port}'
        command = [
            cls.tools['swtpm'], 'socket', '--tpm2', '--tpmstate', f'dir={state}',
            '--server', f'type=tcp,bindaddr=127.0.0.1,port={port}',
            '--ctrl', f'type=tcp,bindaddr=127.0.0.1,port={port + 1}',
            '--flags', 'not-need-init',
        ]
        cls.process = subprocess.Popen(command, stdout=cls.log, stderr=cls.log,
                                       cwd=cls.root, start_new_session=True)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if cls.process.poll() is not None:
                raise RuntimeError('Isolated swtpm failed to start; inspect ' + str(cls.root / 'swtpm.log'))
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                    return
            except OSError:
                time.sleep(0.05)
        cls._stop_instance()
        raise RuntimeError('Timed out waiting for isolated swtpm loopback listener')

    @classmethod
    def _stop_instance(cls):
        if cls.process is None or cls.process.poll() is not None:
            return
        cls.process.terminate()
        try:
            cls.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cls.process.kill()
            cls.process.wait(timeout=3)

    @classmethod
    def tool(cls, name, *args):
        # Every command binds explicitly to our instance. No host TPM fallback.
        command = [cls.tools[name], '-T', cls.tcti, *map(str, args)]
        run = subprocess.run(command, env=cls.env, cwd=cls.root, capture_output=True,
                             text=True, timeout=30)
        if run.returncode:
            raise RuntimeError(f'{name} failed ({run.returncode})\n{run.stdout}\n{run.stderr}')
        return run

    @staticmethod
    def _parse_pcr_yaml(text):
        values = {}
        bank_seen = False
        for line in text.splitlines():
            if not line.strip():
                continue
            if re.fullmatch(r'\s*sha256:\s*', line):
                if bank_seen:
                    raise ValueError('Duplicate SHA256 bank in tpm2_pcrread output')
                bank_seen = True
                continue
            match = re.fullmatch(r'\s*(\d+)\s*:\s*0x([0-9a-fA-F]{64})\s*', line)
            if not bank_seen or not match:
                raise ValueError('Unsupported tpm2_pcrread output line: ' + line)
            index = int(match.group(1))
            if index not in (0, 7) or index in values:
                raise ValueError('Unexpected or duplicated selected PCR')
            values[index] = match.group(2).lower()
        if set(values) != {0, 7}:
            raise ValueError('Incomplete selected PCR output')
        return values

    @staticmethod
    def pcr_document(values):
        return 'EPH_TPM_PCRS_V1\n' + ''.join(f'sha256\t{index}\t{values[index]}\n' for index in (0, 7))

    @staticmethod
    def policy_document(values):
        return 'EPH_TPM_POLICY_V1\nselection\t000081\n' + ''.join(
            f'sha256\t{index}\t{values[index]}\n' for index in (0, 7))

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix='case-', dir=self.root)
        self.files = Path(self.case.name)
        self.addCleanup(self.case.cleanup)

    def scan(self, *, quote=None, pcrs=None, policy=None, nonce=None):
        command = [self.cli, '--json', '-d', 'ev_tpm_quote',
                   '--tpm-quote', quote or self.quote, '--tpm-signature', self.signature,
                   '--tpm-ak', self.ak_pem, '--tpm-pcrs', pcrs or self.pcrs,
                   '--tpm-policy', policy or self.policy, '--tpm-nonce', nonce or self.nonce]
        run = subprocess.run(list(map(str, command)), env=self.env, cwd=self.root,
                             capture_output=True, text=True, timeout=15)
        self.assertTrue(run.stdout, run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual(len(report['detectors']), 1)
        return run, report, report['detectors'][0]

    def assert_rejected(self, run, report, result):
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse(report['complete'])
        self.assertEqual(result['status'], 'DEGRADED')
        self.assertNotEqual(result['verification'], 'quote_and_policy_verified')
        self.assertTrue(any(finding['severity'] == 'HIGH' for finding in report['findings']))

    def test_rsassa_sha256_quote_from_swtpm_is_verified(self):
        run, report, result = self.scan()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(report['complete'])
        self.assertEqual(result['verification'], 'quote_and_policy_verified')
        self.assertEqual(report['findings'], [])
        self.assertIn('PCR_mask=000081', result['note'])

    def test_exact_tpm2b_wrapper_preserves_signed_attestation(self):
        raw = self.quote.read_bytes()
        self.assertEqual(raw[:4], bytes.fromhex('ff544347'))
        wrapped = self.files / 'quote.tpm2b'
        wrapped.write_bytes(len(raw).to_bytes(2, 'big') + raw)
        run, _, result = self.scan(quote=wrapped)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(result['verification'], 'quote_and_policy_verified')

    def test_wrong_expected_nonce_is_rejected(self):
        changed = ('0' if self.nonce[0] != '0' else '1') + self.nonce[1:]
        self.assert_rejected(*self.scan(nonce=changed))

    def test_changed_captured_pcr_value_is_rejected(self):
        changed = dict(self.pcr_values)
        changed[7] = ('0' if changed[7][0] != '0' else '1') + changed[7][1:]
        path = self.files / 'changed-pcrs.tsv'
        path.write_text(self.pcr_document(changed))
        self.assert_rejected(*self.scan(pcrs=path))

    def test_changed_operator_pcr_policy_is_rejected(self):
        changed = dict(self.pcr_values)
        changed[0] = ('0' if changed[0][0] != '0' else '1') + changed[0][1:]
        path = self.files / 'changed-policy.tsv'
        path.write_text(self.policy_document(changed))
        self.assert_rejected(*self.scan(policy=path))


if __name__ == '__main__':
    unittest.main(verbosity=2)
