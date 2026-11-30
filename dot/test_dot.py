import base64
from email.message import Message
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import selectors
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import uuid

from auth import EVENT, SCOPE, Failure, BoundedServer, public_address, webhook
from bridge import Bridge, MAX_REPLY
from client import ACP, Error, Remote, NoRedirect, check_https, configure, enable_macos_trust
from server import handler_for, modern, pairs, registration_diagnostic

CLIENT = 'test-client-' + 'x' * 48
PAIRING = 'test-pairing-' + 'y' * 48


class Harness:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.events = []
        self.bridge = Bridge(self.tmp.name, 'https://bridge.example', CLIENT, PAIRING, self.notify)
        self.addCleanup(self.bridge.db.close)
        self.grant, self.tokens, self.oauth_client = self.oauth()
        self.subscribe()

    def notify(self, url, payload, subscription, event):
        if payload.get('type') == 'verification':
            return 200, json.dumps({'challenge': payload['challenge']}).encode()
        self.events.append(payload)
        return 200, b'{}'

    def oauth(self):
        client = self.bridge.register({'redirect_uris': ['https://chatgpt.com/connector/oauth/test']})
        verifier = 'a' * 64
        args = {'client_id': client['client_id'], 'redirect_uri': client['redirect_uris'][0],
                'response_type': 'code', 'code_challenge_method': 'S256', 'scope': SCOPE,
                'resource': self.bridge.resource, 'state': 'test-state',
                'code_challenge': base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')}
        nonce = self.bridge.authorize_start(args)
        redirect = self.bridge.authorize_finish(nonce, nonce, PAIRING)
        code = parse_qs(urlsplit(redirect).query)['code'][0]
        tokens = self.bridge.exchange({**args, 'grant_type': 'authorization_code', 'code': code, 'code_verifier': verifier})
        return self.bridge.token('Bearer ' + tokens['access_token']), tokens, client

    def subscribe(self, grant=None):
        return self.bridge.subscribe({'name': EVENT, 'delivery': {'mode': 'webhook',
            'url': 'https://callback.example/events', 'secret': 'whsec_' + base64.b64encode(b's' * 32).decode()}}, grant or self.grant)

    def call(self, method, **args):
        return self.bridge.client(method, args, CLIENT)

    def submit(self, text='hello'):
        sid = self.call('sessions/new')['session_id']
        rid = str(uuid.uuid4())
        self.call('submit', session_id=sid, request_id=rid, text=text)
        return sid, rid

    def reply(self, rid, markdown='answer'):
        return self.bridge.rpc('tools/call', {'name': 'reply_to_agent_shell',
            'arguments': {'request_id': rid, 'markdown': markdown}}, self.grant)


class BridgeCase(Harness, unittest.TestCase):
    def test_new_turn_wakes_worker_without_duplicate_notification(self):
        self.assertFalse(self.bridge.work_ready.is_set())
        sid, rid = self.submit()
        self.assertTrue(self.bridge.work_ready.is_set())
        self.bridge.work_ready.clear()
        self.call('submit', session_id=sid, request_id=rid, text='hello')
        self.assertFalse(self.bridge.work_ready.is_set())
        self.bridge.work_once()
        self.assertEqual([e['data'] for e in self.events], [{'request_id': rid}])

    def test_opt_in_chat_report_only_for_current_accepted_turn(self):
        _, rid = self.submit()
        def read():
            return self.bridge.rpc('tools/call', {'name': 'read_agent_shell_request',
                                   'arguments': {'request_id': rid}}, self.grant)['structuredContent']
        self.assertNotIn('delivery_instructions', read())
        self.bridge.report_in_chat = True
        self.assertIn('From Emacs', read()['delivery_instructions'])
        with patch.object(self.bridge, 'read', side_effect=AssertionError('unnecessary history read')):
            first = self.reply(rid)['structuredContent']
            duplicate = self.reply(rid)['structuredContent']
        self.assertIn('same full answer', first['delivery_instructions'])
        self.assertFalse(first['already_accepted'])
        self.assertTrue(duplicate['already_accepted'])
        self.assertNotIn('delivery_instructions', read())
        with self.assertRaises(Failure):
            self.reply(rid, 'conflicting')

    def test_text_unicode_whitespace_roundtrip(self):
        sid, rid = self.submit('  שלום\n\n| x | y |\n|---|---|\n')
        self.bridge.work_once()
        self.assertEqual(self.events[0]['data'], {'request_id': rid})
        self.assertNotIn('שלום', json.dumps(self.events))
        self.assertEqual(self.call('result', request_id=rid)['status'], 'awaiting_dot')
        self.reply(rid, '  תשובה\n')
        self.assertEqual(self.call('sessions/load', session_id=sid)['turns'][0]['reply'], '  תשובה\n')

    def test_idempotent_submit_and_reply(self):
        sid, rid = self.submit()
        self.call('submit', session_id=sid, request_id=rid, text='hello')
        with self.assertRaises(Failure):
            self.call('submit', session_id=sid, request_id=rid, text='changed')
        self.reply(rid)
        self.reply(rid)
        with self.assertRaises(Failure):
            self.reply(rid, 'different answer')
        self.assertEqual(len(self.call('sessions/load', session_id=sid)['turns']), 1)

    def test_busy_session(self):
        sid, _ = self.submit()
        with self.assertRaises(Failure):
            self.call('submit', session_id=sid, request_id=str(uuid.uuid4()), text='second')

    def test_cancel_rejects_late_reply(self):
        _, rid = self.submit()
        self.call('cancel', request_id=rid)
        self.bridge.work_once()
        self.assertEqual(self.events, [])
        with self.assertRaises(Failure):
            self.reply(rid)

    def test_reply_during_callback_is_not_overwritten(self):
        _, rid = self.submit()
        def notify(*_):
            self.reply(rid)
            return 200, b'{}'
        self.bridge.notify = notify
        self.bridge.work_once()
        self.assertEqual(self.call('result', request_id=rid)['status'], 'answered')

    def test_history_is_session_scoped(self):
        sid, rid = self.submit('first')
        self.reply(rid)
        _, other = self.submit('other session')
        self.reply(other)
        second = str(uuid.uuid4())
        self.call('submit', session_id=sid, request_id=second, text='follow-up')
        self.assertEqual(self.bridge.read(second, self.grant)['recent_exchanges'], [{'prompt': 'first', 'reply': 'answer'}])

    def test_wrong_client_key(self):
        with self.assertRaises(Failure):
            self.bridge.client('status', {}, PAIRING)

    def test_new_grant_cannot_take_over_binding(self):
        other, _, _ = self.oauth()
        with self.assertRaises(Failure):
            self.subscribe(other)
        with self.assertRaises(Failure):
            self.bridge.rpc('tools/list', {}, other)

    def test_unpair_old_session_not_exposed_to_new_dot(self):
        sid, rid = self.submit('old private message')
        self.call('unpair')
        other, _, _ = self.oauth()
        self.subscribe(other)
        with self.assertRaises(Failure):
            self.bridge.read(rid, other)
        with self.assertRaises(Failure):
            self.call('submit', session_id=sid, request_id=str(uuid.uuid4()), text='wrong account')

    def test_refresh_rotation_and_revocation(self):
        args = {'client_id': self.oauth_client['client_id'], 'resource': self.bridge.resource,
                'grant_type': 'refresh_token', 'refresh_token': self.tokens['refresh_token']}
        fresh = self.bridge.exchange(args)
        with self.assertRaises(Failure):
            self.bridge.exchange(args)
        self.bridge.revoke(fresh['access_token'])
        self.assertFalse(self.call('status')['connected'])
        with self.assertRaises(Failure):
            self.bridge.token('Bearer ' + fresh['access_token'])

    def test_expired_subscription_fails_without_delivery(self):
        _, rid = self.submit()
        sub = self.bridge.connected()
        sub['expires'] = 1
        self.bridge.put('subscription', sub['id'], sub)
        self.bridge.work_once()
        self.assertEqual(self.call('result', request_id=rid)['status'], 'failed')
        self.assertEqual(self.events, [])

    def test_callback_retry_keeps_event_identity(self):
        _, rid = self.submit()
        def fail(url, payload, sub, event):
            self.events.append(payload)
            return 503, b''
        self.bridge.notify = fail
        self.bridge.work_once()
        self.bridge.db.execute('UPDATE turns SET retry_at=0')
        self.bridge.db.commit()
        self.bridge.work_once()
        self.assertEqual(self.events[0]['eventId'], self.events[1]['eventId'])
        self.assertEqual(self.call('result', request_id=rid)['status'], 'queued')

    def test_restart_recovers_requests(self):
        sid, rid = self.submit()
        second = Bridge(self.tmp.name, 'https://bridge.example', CLIENT, PAIRING, self.notify)
        try:
            self.assertTrue(second.client('status', {}, CLIENT)['connected'])
            self.assertEqual(second.client('sessions/load', {'session_id': sid}, CLIENT)['turns'][0]['id'], rid)
            second.work_once()
            self.assertEqual(second.turn(rid)['status'], 'awaiting_dot')
        finally:
            second.db.close()

    def test_limits(self):
        with self.assertRaises(Failure):
            self.submit('x' * (128 * 1024 + 1))
        self.submit('x' * 128 * 1024)

    def test_attachment_links_and_reply_limits(self):
        _, rid = self.submit()
        def reply(markdown, links):
            return self.bridge.rpc('tools/call', {'name': 'reply_to_agent_shell',
                'arguments': {'request_id': rid, 'markdown': markdown, 'links': links}}, self.grant)
        for link in ('file:///tmp/secret', 'https://user@example.test/image', 'https://example.test/>',
                     'https://example.test:9/file', 'https://example.test/\n'):
            with self.assertRaisesRegex(Failure, 'Invalid HTTPS'):
                reply('Example', [link])
        with self.assertRaises(Failure):
            reply('x' * MAX_REPLY, ['https://example.test/image.png'])
        links = ['https://example.test/image.png'] * 2
        self.assertTrue(reply('Example', links)['structuredContent']['accepted'])
        self.assertTrue(reply('Example', links)['structuredContent']['accepted'])
        result = self.call('result', request_id=rid)['reply']
        self.assertEqual(result.count('https://example.test/image.png'), 1)
        self.assertEqual(self.events, [])

    def test_pin_requires_client_and_completed_reply(self):
        _, rid = self.submit()
        args = {'name': 'todo', 'request_id': rid}
        with self.assertRaises(Failure):
            self.bridge.client('pins/set', args, 'wrong')
        with self.assertRaisesRegex(Failure, 'Only a completed'):
            self.call('pins/set', **args)
        self.reply(rid, '# Todo\n\n- [ ] Example')
        self.call('pins/set', **args)
        with self.assertRaises(Failure):
            self.bridge.rpc('tools/call', {'name': 'pins/get', 'arguments': {'name': 'todo'}}, self.grant)
        self.assertEqual(self.call('pins/get', name='todo')['markdown'], '# Todo\n\n- [ ] Example')
        self.assertEqual(self.call('pins/list')['pins'][0]['request_id'], rid)
        self.call('pins/remove', name='todo')
        self.assertEqual(self.call('pins/list')['pins'], [])
        self.assertEqual(self.call('result', request_id=rid)['status'], 'answered')

    def test_callback_url_blocks_private_networks(self):
        for url in ('http://example.com', 'https://user:pass@example.com', 'https://example.com:8443'):
            with self.assertRaises(Failure):
                webhook(url, {}, {'secret': 'whsec_' + base64.b64encode(b'x'*32).decode(), 'id': 's'}, 'evt')
        for address in ('127.0.0.1', '169.254.169.254', '10.0.0.1', '::1', '::ffff:127.0.0.1'):
            self.assertFalse(public_address(address))

    def test_redirect_registration_restricted(self):
        for url in ('https://chatgpt.com.evil.test/callback', 'https://chatgpt.com/anything', 'http://chatgpt.com/connector/oauth/test'):
            with self.assertRaises(Failure):
                self.bridge.register({'redirect_uris': [url]})

    def test_modern_framing(self):
        request = {'method': 'events/list', 'params': {'_meta': {
            'io.modelcontextprotocol/protocolVersion': '2026-07-28',
            'io.modelcontextprotocol/clientCapabilities': {}}}}
        headers = Message()
        headers['mcp-method'] = 'events/list'
        headers['mcp-protocol-version'] = '2026-07-28'
        self.assertTrue(modern(request, headers))
        headers['mcp-method'] = 'events/list'
        with self.assertRaises(Failure):
            modern(request, headers)
        with self.assertRaises(Failure):
            json.loads('{"x":1,"x":2}', object_pairs_hook=pairs)

    def test_pairing_cookie_required(self):
        with self.assertRaises(Failure):
            self.bridge.authorize_finish('nonce', 'different', PAIRING)

    def test_wrong_pkce_is_rejected(self):
        with self.assertRaises(Failure):
            self.bridge.exchange({'client_id': self.oauth_client['client_id'],
                'resource': self.bridge.resource, 'grant_type': 'authorization_code',
                'code': 'not-a-code', 'code_verifier': 'x' * 64,
                'redirect_uri': self.oauth_client['redirect_uris'][0]})

    def test_callback_verification_must_echo_challenge(self):
        self.bridge.notify = lambda *_: (200, b'{"challenge":"wrong"}')
        with self.assertRaises(Failure):
            self.subscribe()

    def test_signed_webhook_matches_wire_body(self):
        sent = {}
        class Connection:
            def __init__(self, *_args, **_kwargs):
                pass
            def request(self, method, path, body, headers):
                sent.update(body=body, headers=headers)
            def getresponse(self):
                return self
            status = 200
            def read(self, _):
                return b'{}'
            def close(self):
                pass
        key = b's' * 32
        with patch('auth.PinnedHTTPS', Connection), patch('auth.time.time', return_value=12345):
            webhook('https://callback.example/events', {'eventId': 'evt_test'},
                    {'secret': 'whsec_' + base64.b64encode(key).decode(), 'id': 'sub'}, 'evt_test')
        signature = base64.b64encode(hmac.new(key, b'evt_test.12345.' + sent['body'], hashlib.sha256).digest()).decode()
        self.assertEqual(sent['headers']['webhook-signature'], 'v1,' + signature)
        self.assertEqual(sent['headers']['X-MCP-Subscription-Id'], 'sub')

    def test_bounded_history_replay(self):
        sid, rid = self.submit('x' * (128 * 1024))
        self.reply(rid, 'x' * (128 * 1024))
        for _ in range(18):
            self.bridge.db.execute('INSERT INTO turns(id,session,grant_id,created,prompt,reply,status) VALUES(?,?,?,?,?,?,?)',
                (str(uuid.uuid4()), sid, self.grant, time.time(), 'x' * (128 * 1024), 'x' * (128 * 1024), 'answered'))
        self.bridge.db.commit()
        history = self.call('sessions/load', session_id=sid)
        self.assertTrue(history['history_truncated'])
        self.assertLess(len(json.dumps(history).encode()), 4 * 1024 * 1024 + 1024)


class ACPCase(Harness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        bridge = self.bridge
        class LocalRemote:
            def call(self, method, **params):
                try:
                    return bridge.client(method, params, CLIENT)
                except Failure as exc:
                    raise Error(str(exc)) from None
        self.output = io.StringIO()
        self.acp = ACP(LocalRemote(), self.output, poll=0.005)
        self.addCleanup(self.acp.closed.set)
        self.request('initialize', {'protocolVersion': 1}, 1)
        self.request('session/new', {'cwd': '/tmp', 'mcpServers': []}, 2)
        self.sid = self.messages()[-1]['result']['sessionId']

    def request(self, method, params, rid=None):
        value = {'jsonrpc': '2.0', 'method': method, 'params': params}
        if rid is not None:
            value['id'] = rid
        self.acp.handle(value)

    def messages(self):
        with self.acp.lock:
            return [json.loads(line) for line in self.output.getvalue().splitlines()]

    def finish(self):
        with self.acp.lock:
            threads = [p['thread'] for p in self.acp.pending.values()]
        for thread in threads:
            thread.join(2)
            self.assertFalse(thread.is_alive())

    def prompt(self):
        self.request('session/prompt', {'sessionId': self.sid, 'prompt': [{'type': 'text', 'text': 'שלום'}]}, 3)
        limit = time.monotonic() + 2
        while time.monotonic() < limit:
            with self.bridge.lock:
                turns = self.call('sessions/load', session_id=self.sid)['turns']
            if turns:
                return turns[0]['id']
            time.sleep(.005)
        self.fail('Prompt not submitted')

    def test_acp_prompt_and_reply(self):
        rid = self.prompt()
        with self.bridge.lock:
            self.reply(rid, 'תשובה')
        self.finish()
        self.assertEqual(self.messages()[-1], {'jsonrpc': '2.0', 'id': 3, 'result': {'stopReason': 'end_turn'}})
        self.assertEqual(self.messages()[-2]['params']['update']['content']['text'], 'תשובה')

    def test_acp_cancel_while_waiting(self):
        rid = self.prompt()
        self.request('session/cancel', {'sessionId': self.sid})
        self.finish()
        self.assertEqual(self.call('result', request_id=rid)['status'], 'cancelled')
        self.assertEqual(self.messages()[-1]['result']['stopReason'], 'cancelled')

    def test_acp_rejects_attachments(self):
        self.request('session/prompt', {'sessionId': self.sid, 'prompt': [{'type': 'image', 'data': 'x'}]}, 3)
        self.assertIn('text only', self.messages()[-1]['error']['message'])

    def test_acp_does_not_expose_local_tools(self):
        self.request('session/new', {'mcpServers': [{'name': 'private'}]}, 4)
        self.assertIn('local MCP', self.messages()[-1]['error']['message'])

    def test_acp_load_pending_session_continues_wait(self):
        rid = self.prompt()
        self.acp.closed.set()
        self.finish()
        other = ACP(self.acp.remote, io.StringIO(), poll=.005)
        other.initialized = True
        other.handle({'jsonrpc': '2.0', 'id': 5, 'method': 'session/load', 'params': {'sessionId': self.sid}})
        with other.lock:
            thread = other.pending[self.sid]['thread']
        with self.bridge.lock:
            self.reply(rid)
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertIn('answer', other.output.getvalue())


class HTTPCase(Harness, unittest.TestCase):
    def test_registration_diagnostics_are_fixed_categories(self):
        error = Failure('Only exact ChatGPT connector redirect URIs are supported')
        for uri, kind in (('http://127.0.0.1:4567/callback?secret=PRIVATE', 'loopback_http'),
                          ('https://chatgpt.com/unknown/PRIVATE', 'chatgpt_https'),
                          ('https://PRIVATE.example/callback', 'other'),
                          ('https://[invalid', 'invalid')):
            self.assertEqual(registration_diagnostic({'redirect_uris': [uri]}, error),
                             ('redirect_policy', kind, 'none'))
        self.assertEqual(registration_diagnostic({'redirect_uris': 'PRIVATE',
                          'token_endpoint_auth_method': 'PRIVATE'}, Failure('PRIVATE')),
                         ('other', 'missing', 'other'))

    def test_failed_registration_logs_no_client_metadata(self):
        url = self.start_http().replace('/mcp', '/oauth/register')
        data = json.dumps({'redirect_uris': ['http://127.0.0.1:4567/PRIVATE'],
                           'client_name': 'PRIVATE', 'client_secret': 'PRIVATE'}).encode()
        with self.assertLogs('agent-shell-dot.http', level='WARNING') as logs:
            with self.assertRaises(HTTPError) as caught:
                urlopen(Request(url, data, {'Content-Type': 'application/json'}), timeout=2)
            self.assertEqual(caught.exception.code, 400)
            caught.exception.close()
        self.assertIn('reason=redirect_policy callback_kind=loopback_http auth_method=none', logs.output[0])
        self.assertNotIn('PRIVATE', '\n'.join(logs.output))
        self.assertEqual(len(self.bridge.records('client')), 1)

    def test_error_diagnostics_do_not_log_request_secrets(self):
        url = self.start_http()
        with self.assertLogs('agent-shell-dot.http', level='WARNING') as logs:
            with self.assertRaises(HTTPError) as caught:
                urlopen(Request(url + '?secret=DO-NOT-LOG', headers={
                    'Authorization': 'Bearer DO-NOT-LOG', 'User-Agent': 'DO-NOT-LOG'}), timeout=2)
            caught.exception.close()
        self.assertEqual(len(logs.output), 1)
        self.assertIn('route=/agent-dot/mcp status=401', logs.output[0])
        self.assertNotIn('DO-NOT-LOG', logs.output[0])

    def start_http(self):
        server = BoundedServer(('127.0.0.1', 0), handler_for(self.bridge))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f'http://127.0.0.1:{server.server_port}/agent-dot/mcp'

    def test_get_probe_challenges_before_rejecting_sse(self):
        url = self.start_http()
        for token, expected in ((None, 401), ('invalid', 401), (self.tokens['access_token'], 405)):
            headers = {'Accept': 'text/event-stream'}
            if token:
                headers['Authorization'] = 'Bearer ' + token
            with self.assertRaises(HTTPError) as caught:
                urlopen(Request(url, headers=headers), timeout=2)
            response = caught.exception
            self.assertEqual(response.code, expected)
            if expected == 401:
                self.assertIn('resource_metadata=', response.headers['WWW-Authenticate'])
            else:
                self.assertEqual(response.headers['Allow'], 'POST')
            response.close()

    def test_legacy_initialization_and_header_tool_discovery(self):
        url = self.start_http()
        for version in ('2025-03-26', '2025-06-18', '2025-11-25'):
            headers = {'Content-Type': 'application/json',
                       'Authorization': 'Bearer ' + self.tokens['access_token']}
            def rpc(method, params):
                data = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode()
                with urlopen(Request(url, data, headers), timeout=2) as response:
                    return json.load(response)
            initialized = rpc('initialize', {'protocolVersion': version, 'capabilities': {},
                                             'clientInfo': {'name': 'test', 'version': '1'}})
            self.assertEqual(initialized['result']['protocolVersion'], version)
            headers['MCP-Protocol-Version'] = version
            self.assertEqual(len(rpc('tools/list', {})['result']['tools']), 3)
            self.assertEqual(rpc('ping', {})['result'], {})

    def test_real_stdio_acp_over_https(self):
        root = Path(self.tmp.name)
        cert, key = root / 'cert.pem', root / 'tls.key'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(key), '-out', str(cert), '-days', '1', '-subj', '/CN=localhost',
            '-addext', 'subjectAltName=DNS:localhost'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        server = BoundedServer(('127.0.0.1', 0), handler_for(self.bridge))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        client_key = root / 'client.key'
        client_key.write_text(CLIENT)
        client_key.chmod(0o600)
        config = root / 'client.json'
        config.write_text(json.dumps({'url': f'https://localhost:{server.server_port}/agent-dot/client', 'key_file': str(client_key)}))
        config.chmod(0o600)
        proc = subprocess.Popen([sys.executable, str(Path(__file__).with_name('client.py')), '--config', str(config)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, 'SSL_CERT_FILE': str(cert), 'NO_PROXY': 'localhost'})
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        def exchange(method, params, rid):
            proc.stdin.write((json.dumps({'jsonrpc': '2.0', 'id': rid, 'method': method, 'params': params}) + '\n').encode())
            proc.stdin.flush()
        def read():
            self.assertTrue(selector.select(5), 'ACP subprocess did not answer')
            # Read one byte at a time to avoid buffered-reader read-ahead masking readiness.
            line = b''
            while not line.endswith(b'\n'):
                part = os.read(proc.stdout.fileno(), 1)
                self.assertTrue(part, 'ACP process exited early')
                line += part
            return json.loads(line)
        try:
            public_config = root / 'health-only.json'
            public_config.write_text(json.dumps({'url': f'https://localhost:{server.server_port}/agent-dot/client'}))
            public_config.chmod(0o600)
            probe = [sys.executable, str(Path(__file__).with_name('client.py')),
                     '--config', str(public_config), '--check-https']
            env = {**os.environ, 'NO_PROXY': 'localhost'}
            with_ca = subprocess.run(probe, capture_output=True, text=True,
                                     env={**env, 'SSL_CERT_FILE': str(cert)}, timeout=10)
            self.assertEqual(with_ca.returncode, 0, with_ca.stderr)
            self.assertEqual(json.loads(with_ca.stdout)['mailbox_authentication'], 'not tested')
            without_ca = subprocess.run(probe, capture_output=True, text=True, env=env, timeout=10)
            self.assertNotEqual(without_ca.returncode, 0)
            self.assertIn('Python rejected the HTTPS certificate', without_ca.stderr)
            self.assertNotIn('Delivery may be unknown', without_ca.stderr)
            if Path('/usr/bin/curl').exists():
                url = json.loads(config.read_bytes())['url']
                profile = root / 'mac-profile.json'
                mac_key = root / 'mac-client.key'
                mac_key.write_text(CLIENT)
                mac_key.chmod(0o600)
                profile.write_text(json.dumps({'url': url, 'key_file': str(mac_key)}))
                profile.chmod(0o600)
                original = profile.read_bytes()
                with patch('client.sys.platform', 'darwin'):
                    with self.assertRaisesRegex(Error, 'rejected the HTTPS certificate'):
                        enable_macos_trust(profile, url)
                    self.assertEqual(profile.read_bytes(), original)
                    with patch.dict(os.environ, {'CURL_CA_BUNDLE': str(cert), 'NO_PROXY': 'localhost'}):
                        mac_key.write_text(PAIRING)
                        with self.assertRaisesRegex(Error, 'HTTP 401'):
                            enable_macos_trust(profile, url)
                        self.assertEqual(profile.read_bytes(), original)
                        mac_key.write_text(CLIENT)
                        self.assertEqual(enable_macos_trust(profile, url), {'transport': 'macos-curl', 'connected': True})
                        self.assertEqual(profile.stat().st_mode & 0o777, 0o600)
                        self.assertTrue(check_https(profile)['https_verified'])
                        mac = Remote(profile)
                        self.assertTrue(mac.call('status')['connected'])
                        sid = mac.call('sessions/new')['session_id']
                        prompt = 'Test "quoted"\nline with \\ and \u03bb'
                        mac.call('submit', session_id=sid, request_id=str(uuid.uuid4()), text=prompt)
                        self.assertEqual(mac.call('sessions/load', session_id=sid)['turns'][0]['prompt'], prompt)
            exchange('initialize', {'protocolVersion': 1}, 1)
            self.assertEqual(read()['result']['protocolVersion'], 1)
            exchange('session/new', {'cwd': '/tmp', 'mcpServers': []}, 2)
            sid = read()['result']['sessionId']
            exchange('session/prompt', {'sessionId': sid, 'prompt': [{'type': 'text', 'text': 'Synthetic HTTPS smoke'}]}, 3)
            deadline = time.monotonic() + 5
            turns = []
            while not turns and time.monotonic() < deadline:
                turns = self.call('sessions/load', session_id=sid)['turns']
                time.sleep(.01)
            self.assertTrue(turns)
            markdown = '# Synthetic Dot reply\n\n' + '\U0001f4a1' * 120_000
            url = 'https://example.test/image.png'
            request = Request(f'https://localhost:{server.server_port}/agent-dot/mcp',
                json.dumps({'jsonrpc': '2.0', 'id': 42, 'method': 'tools/call',
                            'params': {'name': 'reply_to_agent_shell',
                                       'arguments': {'request_id': turns[0]['id'], 'markdown': markdown,
                                                     'links': [url]}}}).encode(),
                {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self.tokens['access_token']})
            self.assertGreater(len(request.data), 1024 * 1024)
            with urlopen(request, context=ssl.create_default_context(cafile=str(cert)), timeout=5) as response:
                self.assertTrue(json.load(response)['result']['structuredContent']['accepted'])
            expected = markdown + f'\n\n**Attachments**\n\n- [Open attachment 1](<{url}>)'
            chunks = []
            while (message := read()).get('method') == 'session/update':
                chunks.append(message['params']['update']['content']['text'])
            self.assertGreater(len(chunks), 1)
            self.assertEqual(''.join(chunks), expected)
            self.assertEqual(message['result']['stopReason'], 'end_turn')
            proc.stdin.close()
            self.assertEqual(proc.wait(5), 0)
            batch = [
                {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': 1}},
                {'jsonrpc': '2.0', 'id': 2, 'method': 'session/load',
                 'params': {'sessionId': sid, 'cwd': '/tmp', 'mcpServers': []}},
            ]
            resumed = subprocess.run(proc.args, check=True, timeout=10,
                                     env={**os.environ, 'SSL_CERT_FILE': str(cert), 'NO_PROXY': 'localhost'},
                                     input=''.join(json.dumps(r) + '\n' for r in batch),
                                     capture_output=True, text=True)
            messages = [json.loads(line) for line in resumed.stdout.splitlines()]
            self.assertEqual([m['params']['update']['content']['text'] for m in messages
                              if m.get('method') == 'session/update'], ['Synthetic HTTPS smoke', *chunks])
            self.assertEqual(messages[-1]['result'], {})
            def cli(*args):
                return subprocess.run([*proc.args, *args], env={**env, 'SSL_CERT_FILE': str(cert)},
                                      check=True, capture_output=True, text=True, timeout=5).stdout
            cli('--pin', 'example', turns[0]['id'])
            self.assertEqual(cli('--read-pin', 'example'), expected)
            cli('--unpin', 'example')
            self.assertEqual(json.loads(cli('--pins')), {'pins': []})
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(5)
            selector.close()
            for handle in (proc.stdin, proc.stdout, proc.stderr):
                handle.close()
            server.shutdown()
            server.server_close()
            thread.join(2)

    def test_loopback_http_boundary(self):
        server = BoundedServer(('127.0.0.1', 0), handler_for(self.bridge))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = 'http://127.0.0.1:' + str(server.server_port)
        def post(path, body, headers=None):
            request = Request(base + path, json.dumps(body).encode(), {'Content-Type': 'application/json', **(headers or {})})
            return urlopen(request, timeout=2)
        try:
            with self.assertRaises(HTTPError) as denied:
                post('/agent-dot/client', {'method': 'status'})
            self.assertEqual(denied.exception.code, 401)
            with post('/agent-dot/client', {'method': 'status'}, {'X-Agent-Dot-Key': CLIENT}) as response:
                self.assertTrue(json.load(response)['connected'])
            with self.assertRaises(HTTPError):
                post('/agent-dot/mcp', {'method': 'tools/list'}, {'X-Agent-Dot-Key': CLIENT})
            with post('/agent-dot/mcp', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'},
                      {'Authorization': 'Bearer ' + self.tokens['access_token']}) as response:
                self.assertEqual(len(json.load(response)['result']['tools']), 3)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)


class ClientConfigCase(unittest.TestCase):
    def test_configure_preserves_existing_profile_and_validates_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, profile = root / 'key', root / 'profiles' / 'client.json'
            url = 'https://bridge.example/agent-dot/client'
            key.write_text(CLIENT)
            key.chmod(0o644)
            with self.assertRaisesRegex(Error, 'Client key'):
                configure(profile, url, key)
            self.assertFalse(profile.exists())
            key.chmod(0o600)
            self.assertFalse(configure(profile, url, key)['network_tested'])
            self.assertEqual(profile.stat().st_mode & 0o777, 0o600)
            self.assertTrue(configure(profile, url, key)['configured'])
            saved = profile.read_bytes()
            with self.assertRaisesRegex(Error, 'Existing profile differs'):
                configure(profile, 'https://different.example/agent-dot/client', key)
            self.assertEqual(profile.read_bytes(), saved)
            with self.assertRaisesRegex(Error, 'Set url'):
                configure(root / 'unsafe', 'https://bridge.example/agent-dot/client\n', key)

    def test_mac_transport_requires_mac_and_exact_profile_before_status(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'profile'
            for platform, url in [('linux', 'https://approved.test/agent-dot/client'), ('darwin', 'https://other.test/agent-dot/client')]:
                original = json.dumps({'url': url})
                path.write_text(original)
                path.chmod(0o600)
                with patch('client.sys.platform', platform), patch('client.curl_json') as call:
                    with self.assertRaisesRegex(Error, 'only on macOS'):
                        enable_macos_trust(path, 'https://approved.test/agent-dot/client')
                    call.assert_not_called()
                self.assertEqual(path.read_text(), original)

    def test_independent_files_and_https_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, config = root / 'key', root / 'client.json'
            key.write_text(CLIENT)
            key.chmod(0o600)
            config.write_text(json.dumps({'url': 'https://bridge.example/agent-dot/client', 'key_file': str(key)}))
            config.chmod(0o600)
            with patch.dict('os.environ', {'OPENAI_API_KEY': 'must-not-use', 'CODEX_HOME': '/does/not/exist'}):
                self.assertEqual(Remote(config).key, CLIENT)
            config.chmod(0o644)
            with self.assertRaises(Error):
                Remote(config)
            config.chmod(0o600)
            config.write_text(json.dumps({'url': 'http://bridge.example/agent-dot/client', 'key_file': str(key)}))
            with self.assertRaises(Error):
                Remote(config)
            with self.assertRaises(Error):
                NoRedirect().redirect_request(None)


if __name__ == '__main__':
    unittest.main()
