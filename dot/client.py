#!/usr/bin/env python3
"""ACP stdio client for the independently paired Agent Shell Dot bridge."""
import argparse
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class Error(Exception):
    pass


BODY_LIMIT = 32 * 1024 * 1024


def curl_json(url, *, key=None, payload=None):
    """Read one HTTPS JSON response using system curl; never retry or redirect."""
    args = ['/usr/bin/curl', '-q', '--silent', '--globoff', '--proto', '=https',
            '--no-location', '--max-time', '15', '--max-filesize', str(BODY_LIMIT),
            '--write-out', '\n%{http_code}', '--url', url]
    config = b''
    if key is not None:
        if not key.isascii() or not key.isprintable():
            raise Error('Invalid client key file')
        # Feed curl two quoted, printable ASCII config values on stdin. Neither
        # the credential nor the JSON message is visible in argv or a temp file.
        def quote(value):
            return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'
        config = ('header = ' + quote('X-Agent-Dot-Key: ' + key) +
                  '\ndata-binary = ' + quote(json.dumps(payload, ensure_ascii=True)) + '\n').encode('ascii')
        args += ['--header', 'Content-Type: application/json', '--config', '-']
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            # curl consumes the config before issuing the request.
            with proc.stdin:
                proc.stdin.write(config)
            data = proc.stdout.read(BODY_LIMIT + 5)
            if len(data) > BODY_LIMIT + 4:
                raise Error('Bridge response too large')
            code = proc.wait()
        finally:
            if proc.poll() is None:
                proc.kill()
    if code == 60:
        raise Error('macOS curl rejected the HTTPS certificate; no fallback attempted')
    if code == 63:
        raise Error('Bridge response too large')
    if code:
        raise Error(f'Mac HTTPS request failed (curl {code}); no retry attempted')
    body, _, status = data.rpartition(b'\n')
    if status.startswith(b'3'):
        raise Error('Bridge redirected the request; credentials were not forwarded')
    if status != b'200':
        raise Error(f'Bridge request failed (HTTP {status.decode("ascii", "replace")})')
    return json.loads(body)


def use_mac_transport(values):
    transport = values.get('transport', 'python')
    if transport == 'python':
        return False
    if transport != 'macos-curl' or sys.platform != 'darwin' or values.get('macos_trust_url') != values['url']:
        raise Error('macos-curl is supported only on macOS for the explicitly approved profile URL')
    return True


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        raise Error('Bridge redirected the request; credentials were not forwarded')


def check_client_url(url):
    if not isinstance(url, str) or not url.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in url) or '\\' in url:
        raise Error('Set url to https://YOUR-HOST/agent-dot/client')
    parts = urlsplit(url)
    if (parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.password is not None
            or parts.query or parts.fragment or parts.path != '/agent-dot/client'):
        raise Error('Set url to https://YOUR-HOST/agent-dot/client')
    # Accessing port validates it, even when it is not the default HTTPS port.
    _ = parts.port


def read_profile(config):
    config = Path(config).expanduser()
    if not config.is_file() or config.stat().st_mode & 0o077:
        raise Error('Client config must be a regular file with mode 0600')
    values = json.loads(config.read_text())
    check_client_url(values.get('url', ''))
    return values


def client_key(path):
    if not path.is_file() or path.stat().st_mode & 0o077:
        raise Error('Client key must be a regular file with mode 0600')
    with path.open(encoding='ascii') as handle:
        raw = handle.read(4097)
    key = raw.strip()
    if len(raw) > 4096 or len(key) < 32 or not key.isprintable():
        raise Error('Invalid client key file')
    return key


def configure(config, url, key_path):
    check_client_url(url)
    key_path = Path(key_path).expanduser().absolute()
    client_key(key_path)
    config = Path(config).expanduser()
    config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    values = {'url': url, 'key_file': str(key_path)}
    try:
        with os.fdopen(os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as handle:
            json.dump(values, handle, indent=2)
            handle.write('\n')
    except FileExistsError:
        if config.is_symlink() or read_profile(config) != values:
            raise Error('Existing profile differs; choose a new --config path')
    return {'config': str(config), 'configured': True, 'network_tested': False}


def network_error(exc, *, read_only=False):
    reason = getattr(exc, 'reason', exc)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return Error('Python rejected the HTTPS certificate: ' +
                     (getattr(reason, 'verify_message', None) or 'verification failed') +
                     '. Re-pairing will not fix TLS.')
    return Error('Bridge unreachable.' + ('' if read_only else
                 ' Delivery may be unknown; inspect the saved session before resending.'))


def check_https(config):
    # The public health route needs neither a mailbox key nor a paired Dot.
    values = read_profile(config)
    url = values['url'].rsplit('/', 1)[0] + '/health'
    if use_mac_transport(values):
        if curl_json(url) != {'ok': True}:
            raise Error('Unexpected response from bridge health endpoint')
        return {'https_verified': True, 'health': 'ok', 'mailbox_authentication': 'not tested'}
    try:
        with build_opener(NoRedirect()).open(url, timeout=15) as response:
            data = response.read(1025)
        if len(data) > 1024 or json.loads(data) != {'ok': True}:
            raise Error('Unexpected response from bridge health endpoint')
    except HTTPError as exc:
        raise Error(f'Bridge health endpoint returned HTTP {exc.code}') from None
    except (URLError, TimeoutError, OSError) as exc:
        raise network_error(exc, read_only=True) from None
    return {'https_verified': True, 'health': 'ok', 'mailbox_authentication': 'not tested'}


class Remote:
    def __init__(self, config):
        values = read_profile(config)
        self.key = client_key(Path(values['key_file']).expanduser())
        self.url = values['url']
        self.mac_transport = use_mac_transport(values)
        self.opener = build_opener(NoRedirect())

    def call(self, method, **params):
        if self.mac_transport:
            return curl_json(self.url, key=self.key, payload={'method': method, 'params': params})
        request = Request(self.url, json.dumps({'method': method, 'params': params}).encode(),
                          {'Content-Type': 'application/json', 'X-Agent-Dot-Key': self.key})
        try:
            with self.opener.open(request, timeout=15) as response:
                body = response.read(32 * 1024 * 1024 + 1)
                if len(body) > 32 * 1024 * 1024:
                    raise Error('Bridge response too large')
                return json.loads(body)
        except HTTPError as exc:
            try:
                message = json.loads(exc.read(8192)).get('error_description', 'Bridge request failed')
            except (ValueError, UnicodeError):
                message = 'Bridge request failed'
            raise Error(f'{message} (HTTP {exc.code})') from None
        except (URLError, TimeoutError, OSError) as exc:
            raise network_error(exc, read_only=method in (
                'status', 'sessions/list', 'sessions/load', 'pins/list', 'pins/get')) from None


def enable_macos_trust(config, approved_url):
    path = Path(config).expanduser()
    if path.is_symlink():
        raise Error('Refusing to replace a symlinked profile')
    original = path.read_bytes()
    values = json.loads(original)
    values['transport'] = 'macos-curl'
    values['macos_trust_url'] = approved_url
    use_mac_transport(values)
    remote = Remote(path)
    if remote.url != approved_url:
        raise Error('Unexpected bridge URL')
    remote.mac_transport = True
    status = remote.call('status')
    if not isinstance(status, dict) or type(status.get('connected')) is not bool:
        raise Error('Unexpected mailbox status; profile not changed')
    if path.read_bytes() != original:
        raise Error('Profile changed during the check; not saving')
    if json.loads(original).get('transport') != 'macos-curl':
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temp = Path(output.name)
            try:
                output.write((json.dumps(values, indent=2) + '\n').encode())
                output.flush()
                os.replace(temp, path)
            finally:
                temp.unlink(missing_ok=True)
    return {'transport': 'macos-curl', 'connected': status['connected']}


class ACP:
    def __init__(self, remote, output=sys.stdout, poll=1):
        self.remote, self.output, self.poll = remote, output, poll
        self.lock = threading.RLock()
        self.sessions = set()
        self.pending = {}
        self.closed = threading.Event()
        self.initialized = False

    def send(self, value):
        with self.lock:
            if not self.closed.is_set():
                self.output.write(json.dumps({'jsonrpc': '2.0', **value}, ensure_ascii=False) + '\n')
                self.output.flush()

    def update(self, session, text, role='agent'):
        for offset in range(0, len(text), 16 * 1024):
            self.send({'method': 'session/update', 'params': {'sessionId': session,
                       'update': {'sessionUpdate': role + '_message_chunk',
                                  'content': {'type': 'text', 'text': text[offset:offset + 16 * 1024]}}}})

    def error(self, rid, message, code=-32602):
        if rid is not None:
            self.send({'id': rid, 'error': {'code': code, 'message': message}})

    def handle(self, request):
        rid = request.get('id') if isinstance(request, dict) else None
        if not isinstance(request, dict) or request.get('jsonrpc') != '2.0' or isinstance(rid, bool) or (rid is not None and not isinstance(rid, (str, int))):
            self.error(None, 'Invalid request')
            return
        method, params = request.get('method'), request.get('params', {})
        try:
            if not isinstance(params, dict):
                raise Error('Expected object parameters')
            if method == 'initialize':
                if params.get('protocolVersion') != 1:
                    raise Error('ACP protocol version 1 is required')
                self.initialized = True
                result = {'protocolVersion': 1, 'agentCapabilities': {'loadSession': True,
                          'promptCapabilities': {'image': False, 'audio': False, 'embeddedContext': False}},
                          'authMethods': [], 'agentInfo': {'name': 'agent-shell-dot', 'version': '0.2.0'}}
            elif not self.initialized:
                raise Error('Initialize ACP first')
            elif method == 'session/new':
                if params.get('mcpServers'):
                    raise Error('Dot bridge does not expose local MCP servers')
                sid = self.remote.call('sessions/new')['session_id']
                self.sessions.add(sid)
                result = {'sessionId': sid}
            elif method == 'session/load':
                if params.get('mcpServers'):
                    raise Error('Dot bridge does not expose local MCP servers')
                sid = params.get('sessionId')
                if sid in self.pending:
                    raise Error('This session is already waiting for a reply')
                history = self.remote.call('sessions/load', session_id=sid)
                turns = history['turns']
                self.sessions.add(sid)
                if history.get('history_truncated'):
                    self.update(sid, '[Recent exchanges shown; older history remains in the bridge database.]\n')
                for turn in turns:
                    self.update(sid, turn['prompt'], 'user')
                    if turn['reply']:
                        self.update(sid, turn['reply'])
                    elif turn['status'] in ('cancelled', 'failed'):
                        self.update(sid, '[' + turn['status'] + ']\n')
                waiting = next((t for t in turns if t['status'] in ('queued', 'awaiting_dot')), None)
                if waiting:
                    self.start_wait(sid, waiting['id'], None)
                result = {}
            elif method in ('session/prompt', 'session/cancel'):
                sid = params.get('sessionId')
                if sid not in self.sessions:
                    raise Error('Load or create the session first')
                if method == 'session/cancel':
                    with self.lock:
                        pending = self.pending.get(sid)
                        if pending:
                            pending['cancel'].set()
                    return
                if rid is None:
                    raise Error('Prompts require a request ID')
                blocks = params.get('prompt')
                if not isinstance(blocks, list) or not blocks or any(
                        not isinstance(b, dict) or b.get('type') != 'text' or not isinstance(b.get('text'), str) for b in blocks):
                    raise Error('This bridge supports text only; attachments are not silently discarded')
                if sid in self.pending:
                    raise Error('A reply is already pending')
                text = '\n'.join(b['text'] for b in blocks)
                if not text.strip() or len(text.encode()) > 128 * 1024:
                    raise Error('Prompt must be nonempty and at most 128 KiB')
                request_id = str(uuid.uuid4())
                self.start_wait(sid, request_id, rid, text)
                return
            elif method == 'notifications/initialized':
                return
            else:
                self.error(rid, 'Method not supported', -32601)
                return
            if rid is not None:
                self.send({'id': rid, 'result': result})
        except (Error, KeyError, TypeError, ValueError) as exc:
            self.error(rid, str(exc))

    def start_wait(self, sid, request_id, rid, text=None):
        state = {'cancel': threading.Event(), 'request_id': request_id}
        with self.lock:
            if len(self.pending) >= 8:
                raise Error('Too many active requests')
            self.pending[sid] = state
        thread = threading.Thread(target=self.wait, args=(sid, request_id, rid, text, state), daemon=True)
        state['thread'] = thread
        thread.start()

    def wait(self, sid, request_id, rid, text, state):
        try:
            if text is not None:
                self.remote.call('submit', session_id=sid, request_id=request_id, text=text)
            deadline = time.monotonic() + 1830
            while not self.closed.is_set():
                if state['cancel'].is_set():
                    self.remote.call('cancel', request_id=request_id)
                    if rid is not None:
                        self.send({'id': rid, 'result': {'stopReason': 'cancelled'}})
                    return
                result = self.remote.call('result', request_id=request_id)
                if result['status'] == 'answered':
                    self.update(sid, result['reply'])
                    if rid is not None:
                        self.send({'id': rid, 'result': {'stopReason': 'end_turn'}})
                    return
                if result['status'] == 'cancelled':
                    if rid is not None:
                        self.send({'id': rid, 'result': {'stopReason': 'cancelled'}})
                    return
                if result['status'] == 'failed':
                    raise Error(result.get('error') or 'Dot request failed')
                if time.monotonic() >= deadline:
                    raise Error('Still waiting for Dot. Reload this saved session to check again.')
                state['cancel'].wait(self.poll)
        except Exception as exc:
            message = str(exc) if isinstance(exc, Error) else 'Dot transport failed; reload the saved session before resending'
            if rid is None:
                self.update(sid, '[Bridge error: ' + message + ']\n')
            else:
                self.error(rid, message, -32603)
        finally:
            with self.lock:
                self.pending.pop(sid, None)

    def run(self, stream=sys.stdin):
        try:
            while True:
                line = stream.readline(1024 * 1024 + 1)
                if not line:
                    break
                if len(line) > 1024 * 1024:
                    raise Error('ACP request too large')
                try:
                    self.handle(json.loads(line))
                except ValueError:
                    self.send({'id': None, 'error': {'code': -32700, 'message': 'Invalid JSON'}})
        finally:
            # EOF is not cancellation: durable requests can be resumed after Emacs exits.
            self.closed.set()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default=str(Path.home() / '.config/agent-shell-dot/standalone/client.json'))
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--status', action='store_true')
    action.add_argument('--check-https', action='store_true',
                        help='Check configured HTTPS transport and bridge health without reading the client key')
    action.add_argument('--enable-macos-trust', metavar='EXACT_CLIENT_URL',
                        help='Try authenticated status with macOS system curl and save to this profile on success')
    action.add_argument('--sessions', action='store_true')
    action.add_argument('--history', metavar='SESSION_ID', help='List recent exchanges and their request IDs')
    action.add_argument('--configure', nargs=2, metavar=('CLIENT_URL', 'KEY_FILE'),
                        help='Validate an existing key and create a profile without overwriting or connecting')
    action.add_argument('--pins', action='store_true', help='List saved reply snapshots')
    action.add_argument('--pin', nargs=2, metavar=('NAME', 'REQUEST_ID'), help='Save a completed reply under NAME')
    action.add_argument('--read-pin', metavar='NAME', help='Print the pinned Markdown to stdout')
    action.add_argument('--unpin', metavar='NAME', help='Remove the pin, not the original reply')
    action.add_argument('--unpair', action='store_true', help='Revoke all Dot grants and cancel pending requests')
    args = parser.parse_args()
    try:
        if args.configure:
            print(json.dumps(configure(args.config, *args.configure), indent=2))
            return 0
        if args.enable_macos_trust:
            print(json.dumps(enable_macos_trust(args.config, args.enable_macos_trust), indent=2))
            return 0
        if args.check_https:
            print(json.dumps(check_https(args.config), indent=2))
            return 0
        remote = Remote(args.config)
        if args.read_pin is not None:
            sys.stdout.write(remote.call('pins/get', name=args.read_pin)['markdown'])
        elif args.pin:
            print(json.dumps(remote.call('pins/set', name=args.pin[0], request_id=args.pin[1]), indent=2))
        elif args.unpin is not None:
            print(json.dumps(remote.call('pins/remove', name=args.unpin), indent=2))
        elif args.history is not None:
            print(json.dumps(remote.call('sessions/load', session_id=args.history), indent=2, ensure_ascii=False))
        elif args.status or args.sessions or args.pins or args.unpair:
            method = 'unpair' if args.unpair else 'sessions/list' if args.sessions else 'pins/list' if args.pins else 'status'
            print(json.dumps(remote.call(method), indent=2))
        else:
            ACP(remote).run()
    except (Error, OSError, ValueError, KeyError) as exc:
        print(f'Agent Shell Dot: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
