"""Real loopback TLS requests against recorded Keylime API2.4 schema fixtures."""
import copy
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from support import REPO, build_scanner


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        fixture = self.server.fixture
        fixture.requests.append((self.path, dict(self.headers)))
        if fixture.delay:
            time.sleep(fixture.delay)
        body = fixture.body
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        try:
            self.send_response(fixture.status)
            self.send_header('Content-Type', fixture.content_type)
            self.send_header('Content-Length', str(len(body)))
            if fixture.redirect:
                self.send_header('Location', fixture.redirect)
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass


class FixtureServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, ssl.SSLError)):
            return  # Expected client rejection of a fixture certificate or timeout.
        super().handle_error(request, client_address)


class Fixture:
    def __init__(self, cert, key, ca, body, mtls=False):
        self.body = body
        self.status = 200
        self.content_type = 'application/json; charset=utf-8'
        self.delay = 0
        self.redirect = ''
        self.requests = []
        self.server = FixtureServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.server.fixture = self
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        if mtls:
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(cafile=ca)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.url = f'https://localhost:{self.port}'
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


@unittest.skipUnless(Path('/usr/bin/openssl').is_file(), 'TLS fixtures require OpenSSL')
class KeylimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (REPO / 'build').mkdir(exist_ok=True)
        cls.temp = tempfile.TemporaryDirectory(prefix='keylime-', dir=REPO / 'build')
        cls.root = Path(cls.temp.name)
        cls.cli = build_scanner(cls.root)
        cls.ca = cls.root / 'ca.pem'
        cls.ca_key = cls.root / 'ca.key'
        cls.openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=Ephedrine fixture CA', '-keyout', cls.ca_key, '-out', cls.ca)
        for kind, extension in [('server', 'serverAuth'), ('client', 'clientAuth')]:
            key = cls.root / (kind + '.key')
            request = cls.root / (kind + '.csr')
            cert = cls.root / (kind + '.pem')
            settings = cls.root / (kind + '.ext')
            settings.write_text('basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=' + extension + '\n' + ('subjectAltName=DNS:localhost\n' if kind == 'server' else ''))
            cls.openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + kind, '-keyout', key, '-out', request)
            cls.openssl('x509', '-req', '-in', request, '-CA', cls.ca, '-CAkey', cls.ca_key, '-CAcreateserial', '-days', '2', '-extfile', settings, '-out', cert)
        cls.bad_ca = cls.root / 'other-ca.pem'
        cls.openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=Other fixture CA', '-keyout', cls.root / 'other-ca.key', '-out', cls.bad_ca)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @staticmethod
    def openssl(*args):
        run = subprocess.run(['/usr/bin/openssl', *map(str, args)], capture_output=True, timeout=30)
        if run.returncode:
            raise RuntimeError(run.stderr.decode(errors='replace'))

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix='case-', dir=self.root)
        self.addCleanup(self.case.cleanup)
        self.files = Path(self.case.name)
        for part in ['proc', 'sys', 'etc']:
            (self.files / part).mkdir()
        self.env = {**os.environ, 'EPH_TEST_ROOT': str(self.files)}
        self.policy = json.dumps({'0': ['ab' * 32], 'mask': '0x1'}, sort_keys=True)
        self.digest = hashlib.sha256(self.policy.encode()).hexdigest()
        self.body = {'code': 200, 'status': 'Success', 'results': {
            'operational_state': 3, 'tpm_policy': self.policy,
            'attestation_count': 17, 'last_successful_attestation': int(time.time()),
            'attestation_status': 'PASS', 'has_mb_refstate': 1, 'has_runtime_policy': 0,
            'ip': '192.0.2.1', 'port': 9002, 'meta_data': None,
            'accept_tpm_hash_algs': ['sha256'], 'verifier_id': 'verifier-fixture'}}
        self.fixture = self.new_fixture()

    def new_fixture(self, mtls=False):
        fixture = Fixture(self.root / 'server.pem', self.root / 'server.key', self.ca, copy.deepcopy(self.body), mtls)
        self.addCleanup(fixture.close)
        return fixture

    def scan(self, *extra, fixture=None, configured=True, environment=None, engine=False):
        fixture = fixture or self.fixture
        args = [self.cli, '--json', *(['-e', 'evidence'] if engine else ['-d', 'ev_keylime_live'])]
        if configured:
            args += ['--keylime-url', fixture.url, '--keylime-agent', 'agent-123', '--keylime-ca', self.ca,
                     '--keylime-policy-digest', self.digest]
        args += list(extra)
        run = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=15, env=environment or self.env)
        report = json.loads(run.stdout) if run.stdout else None
        return run, report

    def rejected(self, run, report):
        self.assertNotEqual(run.returncode, 0, run.stderr)
        self.assertFalse(report['complete'])
        self.assertEqual(report['detectors'][0]['status'], 'DEGRADED')

    def test_live_https_single_agent_pinned_policy(self):
        run, report = self.scan()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(report['complete'])
        self.assertEqual(report['detectors'][0]['verification'], 'tls_authenticated_verifier_state')
        self.assertIn(self.digest, report['detectors'][0]['coverage'])
        self.assertIn('historical_last_success=', report['detectors'][0]['coverage'])
        self.assertIn('Historical policy revision binding is unavailable', report['detectors'][0]['coverage'])
        self.assertEqual(self.fixture.requests[0][0], '/v2.4/agents/agent-123')
        self.assertEqual(len(self.fixture.requests), 1)

    def test_live_mtls_uses_client_credentials(self):
        fixture = self.new_fixture(mtls=True)
        run, _ = self.scan('--keylime-client-cert', self.root / 'client.pem', '--keylime-client-key', self.root / 'client.key', fixture=fixture)
        self.assertEqual(run.returncode, 0)
        self.assertEqual(len(fixture.requests), 1)

    def test_evidence_engine_with_only_keylime_configured(self):
        run, report = self.scan(engine=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(report['complete'])
        keylime = next(d for d in report['detectors'] if d['id'] == 'ev_keylime_live')
        self.assertEqual(keylime['status'], 'OK')
        for detector in report['detectors']:
            if detector['id'] != 'ev_keylime_live':
                self.assertEqual(detector['status'], 'SKIPPED')

    def test_mtls_required_without_client_certificate_fails(self):
        self.rejected(*self.scan(fixture=self.new_fixture(mtls=True)))

    def test_bad_ca_and_hostname_are_rejected(self):
        self.rejected(*self.scan('--keylime-ca', self.bad_ca))
        self.rejected(*self.scan('--keylime-url', f'https://127.0.0.1:{self.fixture.port}'))
        self.assertEqual(self.fixture.requests, [])

    def test_redirect_is_not_followed(self):
        self.fixture.status = 302
        self.fixture.redirect = self.fixture.url + '/different-agent'
        self.rejected(*self.scan())
        self.assertEqual(len(self.fixture.requests), 1)

    def test_stale_future_or_missing_success_is_incomplete(self):
        result = self.fixture.body['results']
        for timestamp, count in [(int(time.time()) - 1000, 17), (int(time.time()) + 3600, 17), (0, 0), (int(time.time()), 0)]:
            result['last_successful_attestation'] = timestamp
            result['attestation_count'] = count
            self.rejected(*self.scan())

    def test_retry_provision_pending_and_unknown_states_are_incomplete(self):
        for state in [0, 1, 2, 4, 5, 6, 7, 8, 10, 999, None]:
            self.fixture.body['results']['operational_state'] = state
            self.rejected(*self.scan())

    def test_invalid_quote_reports_authenticated_failure(self):
        for state in [9]:
            self.fixture.body['results'].update(operational_state=state, attestation_status='FAIL', last_successful_attestation=0, attestation_count=0)
            run, report = self.scan()
            self.assertEqual(run.returncode, 2)
            self.assertTrue(report['complete'])
            self.assertEqual(report['findings'][0]['severity'], 'HIGH')
            self.assertIn('Keylime verifier', report['findings'][0]['title'])
            self.assertIn('invalid quote', report['findings'][0]['title'])

    def test_generic_failed_state_does_not_imply_invalid_quote(self):
        self.fixture.body['results'].update(operational_state=7, attestation_status='FAIL')
        run, report = self.scan()
        self.rejected(run, report)
        self.assertEqual(report['findings'], [])
        self.assertIn('monitoring, communication, or verifier failure', report['detectors'][0]['note'])

    def test_tenant_stopped_state_never_implies_attestation_failure(self):
        self.fixture.body['results'].update(operational_state=10, attestation_status='FAIL')
        run, report = self.scan()
        self.rejected(run, report)
        self.assertEqual(report['findings'], [])
        self.assertIn('stopped or tenant-terminated', report['detectors'][0]['note'])

    def test_conflicting_attestation_status_is_incomplete(self):
        self.fixture.body['results']['operational_state'] = 7
        self.rejected(*self.scan())
        self.fixture.body['results'].update(operational_state=3, attestation_status='FAIL')
        self.rejected(*self.scan())

    def test_supported_extra_metadata_and_legacy_optional_status(self):
        self.fixture.body['results']['meta_data'] = {'label': '日本🙂', 'nested': [True, False, None, 1.25]}
        del self.fixture.body['results']['attestation_status']
        run, _ = self.scan()
        self.assertEqual(run.returncode, 0)

    def test_wrong_agent_or_policy_is_rejected(self):
        self.fixture.body['results']['agent_id'] = 'another-agent'
        self.rejected(*self.scan())
        del self.fixture.body['results']['agent_id']
        self.rejected(*self.scan('--keylime-policy-digest', '00' * 32))

    def test_policy_pin_is_exact_decoded_string_bytes(self):
        self.fixture.body['results']['tpm_policy'] = self.policy.replace(' ', '')
        self.rejected(*self.scan())
        digest = hashlib.sha256(self.fixture.body['results']['tpm_policy'].encode()).hexdigest()
        run, _ = self.scan('--keylime-policy-digest', digest)
        self.assertEqual(run.returncode, 0)

    def test_empty_or_invalid_pcr_selection_is_unsupported(self):
        for policy in ['{}', '{"mask":"0x0"}', '{"mask":"0x1000000"}', '{"mask":"0x1","mask":"0x2"}', '{"mask":"0xgg"}',
                       '{"mask":"0x1"}', '{"mask":"0x1","0":[]}', '{"mask":"0x1","0":["bad"]}',
                       '{"mask":"0x2","0":["' + 'ab' * 32 + '"]}']:
            self.fixture.body['results']['tpm_policy'] = policy
            digest = hashlib.sha256(policy.encode()).hexdigest()
            self.rejected(*self.scan('--keylime-policy-digest', digest))

    def test_bad_json_duplicate_keys_and_types_are_rejected(self):
        valid = json.dumps(self.body).encode()
        samples = [b'', b'not-json', valid[:-1], valid + b'{}', b'\xff',
                   valid.replace(b'"code": 200', b'"code": 200, "code": 200'),
                   valid.replace(b'"operational_state": 3', b'"operational_state": 3, "operational_\\u0073tate": 7'),
                   valid.replace(b'"meta_data": null', b'"meta_data": {"x":1,"x":2}'),
                   valid.replace(b'"meta_data": null', b'"meta_data": "\\uD800"'),
                   valid.replace(b'"meta_data": null', b'"meta_data": "\\u0000"'),
                   valid.replace(b'"agent-123"', b'"agent-123\\u0000"'),
                   valid.replace(b'"attestation_count": 17', b'"attestation_count": true'),
                   valid.replace(b'"operational_state": 3', b'"operational_state": 3.0')]
        for body in samples:
            if body == valid:  # Skip a replacement absent in the upstream single-agent schema.
                continue
            self.fixture.body = body
            self.rejected(*self.scan())

    def test_body_bound_and_non_json_content_type(self):
        self.fixture.body = b' ' * 65537
        self.rejected(*self.scan())
        self.fixture.body = copy.deepcopy(self.body)
        self.fixture.content_type = 'text/html'
        self.rejected(*self.scan())

    def test_timeout_is_bounded(self):
        self.fixture.delay = 6
        started = time.monotonic()
        self.rejected(*self.scan())
        self.assertLess(time.monotonic() - started, 9)

    def test_proxy_environment_cannot_redirect_request(self):
        env = {**self.env, 'https_proxy': 'http://127.0.0.1:9', 'HTTPS_PROXY': 'http://127.0.0.1:9', 'ALL_PROXY': 'http://127.0.0.1:9', 'NO_PROXY': ''}
        run, _ = self.scan(environment=env)
        self.assertEqual(run.returncode, 0)

    def test_ambient_openssl_config_cannot_replace_tls_provider(self):
        config = self.files / 'ambient-openssl.cnf'
        config.write_text('openssl_conf = openssl_init\n[openssl_init]\nproviders = providers\n[providers]\nnull = null_sect\n[null_sect]\nactivate = 1\n')
        run, report = self.scan(environment={**self.env, 'OPENSSL_CONF': str(config)})
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(report['complete'])
        self.assertEqual(report['detectors'][0]['verification'], 'tls_authenticated_verifier_state')

    def test_invalid_origin_api_and_agent_do_not_make_requests(self):
        for extra in [('--keylime-url', 'http://localhost'), ('--keylime-url', self.fixture.url + '/prefix'),
                      ('--keylime-url', self.fixture.url + '?query=yes'), ('--keylime-url', self.fixture.url + '#fragment'),
                      ('--keylime-url', self.fixture.url.replace('https://', 'https://u:p@')),
                      ('--keylime-api-version', '2.6'), ('--keylime-agent', '../other')]:
            self.rejected(*self.scan(*extra))
        self.assertEqual(self.fixture.requests, [])

    def test_unsuccessful_envelope_and_status(self):
        self.fixture.status = 404
        self.rejected(*self.scan())
        self.fixture.status = 200
        self.fixture.body['code'] = 404
        self.rejected(*self.scan())

    def test_explicit_unconfigured_detector_fails(self):
        self.rejected(*self.scan(configured=False))


if __name__ == '__main__':
    unittest.main(verbosity=2)
