#!/usr/bin/env python3
"""Serve the separately paired Dot mailbox behind an existing HTTPS proxy."""
import argparse
import base64
import html
import json
import logging
import os
from pathlib import Path
import secrets
import threading
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

from auth import BoundedServer, Failure, SCOPE, secret_file
from bridge import Bridge

PREFIX = '/agent-dot'
VERSION = '2026-07-28'
LEGACY_VERSIONS = ('2025-03-26', '2025-06-18', '2025-11-25')
LOG = logging.getLogger('agent-shell-dot.http')
ROUTES = frozenset((PREFIX + suffix) for suffix in (
    '/mcp', '/client', '/health', '/oauth/resource', '/oauth/register',
    '/oauth/authorize', '/oauth/token', '/oauth/revoke',
    '/.well-known/oauth-authorization-server')) | frozenset((
    '/.well-known/oauth-protected-resource/agent-dot/mcp',
    '/.well-known/oauth-authorization-server/agent-dot'))


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Failure('Duplicate JSON key')
        result[key] = value
    return result


def form(raw):
    values = parse_qs(raw, max_num_fields=20)
    if any(len(value) != 1 for value in values.values()):
        raise Failure('Duplicate form parameter')
    return {key: value[0] for key, value in values.items()}


def registration_diagnostic(data, exc):
    """Classify a rejected registration without retaining client-supplied text."""
    reasons = {
        'Invalid redirect_uris': 'redirect_list',
        'Invalid redirect URI': 'redirect_value',
        'Only exact ChatGPT connector redirect URIs are supported': 'redirect_policy',
        'Only public PKCE clients are supported': 'client_auth_policy',
        'Registration limit reached': 'capacity',
    }
    kinds = set()
    redirects = data.get('redirect_uris')
    for redirect in redirects[:4] if isinstance(redirects, list) else []:
        try:
            url = urlsplit(redirect) if isinstance(redirect, str) else None
            if url is None:
                kind = 'invalid'
            elif url.scheme == 'http' and url.hostname in ('127.0.0.1', 'localhost', '::1'):
                kind = 'loopback_http'
            elif url.scheme == 'https' and url.netloc == 'chatgpt.com':
                kind = 'chatgpt_https'
            else:
                kind = 'other'
        except ValueError:
            kind = 'invalid'
        kinds.add(kind)
    method = data.get('token_endpoint_auth_method', 'none')
    if method not in ('none', 'client_secret_basic', 'client_secret_post', 'private_key_jwt'):
        method = 'other'
    return (reasons.get(str(exc), 'other'), ','.join(sorted(kinds)) or 'missing', method)


def modern(request, headers):
    method, params = request['method'], request.get('params', {})
    meta = params.get('_meta', {})
    if not isinstance(meta, dict):
        raise Failure('Invalid MCP metadata')
    versions = headers.get_all('mcp-protocol-version') or []
    if len(versions) > 1 or (versions and versions[0] not in (*LEGACY_VERSIONS, VERSION)):
        raise Failure('Unsupported MCP protocol version', rpc=-32020)
    enabled = method == 'server/discover' or method.startswith('events/') or versions == [VERSION] or 'io.modelcontextprotocol/protocolVersion' in meta
    if not enabled:
        return False
    for key, expected in (('mcp-protocol-version', VERSION), ('mcp-method', method)):
        if headers.get_all(key) != [expected]:
            raise Failure('MCP headers do not match the request', rpc=-32020)
    if meta.get('io.modelcontextprotocol/protocolVersion') != VERSION or not isinstance(meta.get('io.modelcontextprotocol/clientCapabilities'), dict):
        raise Failure('MCP protocol metadata is required', rpc=-32602)
    if method == 'tools/call':
        values = headers.get_all('mcp-name') or []
        if len(values) != 1:
            raise Failure('Mcp-Name is required', rpc=-32020)
        name = values[0]
        if name.startswith('=?base64?') and name.endswith('?='):
            name = base64.b64decode(name[9:-2], validate=True).decode()
        if name != params.get('name'):
            raise Failure('Mcp-Name does not match the tool', rpc=-32020)
    return True


def handler_for(bridge):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send(self, status, value, headers=None, html_response=False, redirect=None):
            # Only fixed route labels/statuses: never log query strings, tokens or bodies.
            if status >= 400 or (isinstance(value, dict) and 'error' in value):
                path = urlsplit(self.path).path
                LOG.warning('request_failed method=%s route=%s status=%d',
                            self.command if self.command in ('GET', 'POST') else 'other',
                            path if path in ROUTES else 'other', status)
            body = value.encode() if html_response else json.dumps(value, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header('Content-Type', ('text/html' if html_response else 'application/json') + '; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'same-origin' if redirect else 'no-referrer')
            self.send_header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; form-action 'self'" + (' ' + redirect if redirect else ''))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def fail(self, exc, rpc_id=None):
            headers = {}
            if exc.status == 401 and urlsplit(self.path).path == PREFIX + '/mcp':
                headers['WWW-Authenticate'] = f'Bearer resource_metadata="{bridge.issuer}/oauth/resource", scope="{SCOPE}"'
            if rpc_id is not None and exc.status != 401:
                error = {'code': exc.rpc, 'message': str(exc)}
                if exc.rpc == -32015:
                    error['data'] = {'reason': 'challenge_failed'}
                return self.send(200, {'jsonrpc': '2.0', 'id': rpc_id, 'error': error})
            self.send(exc.status, {'error': exc.oauth or 'invalid_request', 'error_description': str(exc)}, headers)

        def do_GET(self):
            try:
                parts = urlsplit(self.path)
                if parts.path == PREFIX + '/mcp':
                    if self.headers.get('Origin') not in (None, bridge.origin, 'https://chatgpt.com'):
                        raise Failure('Untrusted origin', 403)
                    bridge.token(self.headers.get('Authorization', ''))
                    return self.send(405, {'error': 'Use POST; this server does not offer an SSE stream'}, {'Allow': 'POST'})
                if parts.path in (PREFIX + '/oauth/resource', '/.well-known/oauth-protected-resource/agent-dot/mcp'):
                    return self.send(200, bridge.metadata())
                if parts.path in (PREFIX + '/.well-known/oauth-authorization-server', '/.well-known/oauth-authorization-server/agent-dot'):
                    return self.send(200, bridge.oauth_metadata())
                if parts.path == PREFIX + '/health':
                    return self.send(200, {'ok': True})
                if parts.path == PREFIX + '/oauth/authorize':
                    args = form(parts.query)
                    nonce = bridge.authorize_start(args)
                    page = ('<!doctype html><meta charset="utf-8"><title>Pair Agent Shell with your Dot</title>'
                            '<h1>Pair Agent Shell with your Dot</h1><p>This grants access only to messages you explicitly '
                            'send from Emacs and allows replies. It does not grant filesystem or terminal access. '
                            'Use the ChatGPT account that owns your intended Dot. No OpenAI or Codex login is changed.</p>'
                            '<form method="post" action="/agent-dot/oauth/authorize">'
                            '<label>Agent Shell pairing key <input type="password" name="pairing_key" required autocomplete="off"></label>'
                            '<input type="hidden" name="nonce" value="' + html.escape(nonce) + '">'
                            '<button type="submit">Pair this Dot</button></form>')
                    return self.send(200, page, {'Set-Cookie': f'agent_dot_pairing={nonce}; Path=/agent-dot/oauth; Secure; HttpOnly; SameSite=Lax; Max-Age=600'}, True, args['redirect_uri'])
                raise Failure('Not found', 404)
            except Failure as exc:
                self.fail(exc)
            except Exception:
                self.send(400, {'error': 'Invalid request'})

        def do_POST(self):
            rpc_id = None
            try:
                parts = urlsplit(self.path)
                if parts.query or self.headers.get('Transfer-Encoding'):
                    raise Failure('Query parameters and chunked requests are not accepted')
                if self.headers.get('Origin') not in (None, bridge.origin, 'https://chatgpt.com'):
                    raise Failure('Untrusted origin', 403)
                if len(self.headers.get_all('Content-Length') or []) != 1:
                    raise Failure('One Content-Length header is required')
                size = int(self.headers['Content-Length'])
                # MCP replies can contain 512 KiB of Markdown, with JSON escaping.
                limit = 4 * 1024 * 1024 if parts.path == PREFIX + '/mcp' else 1024 * 1024
                if not 0 < size <= limit:
                    raise Failure('Request too large or empty', 413)
                self.connection.settimeout(15)
                raw = self.rfile.read(size)
                if len(raw) != size:
                    raise Failure('Incomplete body')
                data = (form(raw.decode()) if self.headers.get('Content-Type', '').startswith('application/x-www-form-urlencoded')
                        else json.loads(raw, object_pairs_hook=pairs))
                if not isinstance(data, dict):
                    raise Failure('Expected object')
                if parts.path == PREFIX + '/oauth/register':
                    try:
                        registered = bridge.register(data)
                    except Failure as exc:
                        LOG.warning('registration_rejected reason=%s callback_kind=%s auth_method=%s',
                                    *registration_diagnostic(data, exc))
                        raise
                    return self.send(201, registered)
                if parts.path == PREFIX + '/oauth/authorize':
                    cookies = dict(c.strip().split('=', 1) for c in self.headers.get('Cookie', '').split(';') if '=' in c)
                    location = bridge.authorize_finish(data.get('nonce', ''), cookies.get('agent_dot_pairing', ''), data.get('pairing_key', ''))
                    return self.send(303, {}, {'Location': location, 'Set-Cookie': 'agent_dot_pairing=; Path=/agent-dot/oauth; Secure; HttpOnly; Max-Age=0'})
                if parts.path == PREFIX + '/oauth/token':
                    return self.send(200, bridge.exchange(data))
                if parts.path == PREFIX + '/oauth/revoke':
                    bridge.revoke(data.get('token', ''))
                    return self.send(200, {})
                if parts.path == PREFIX + '/client':
                    return self.send(200, bridge.client(data.get('method'), data.get('params', {}), self.headers.get('X-Agent-Dot-Key', '')))
                if parts.path != PREFIX + '/mcp':
                    raise Failure('Not found', 404)
                grant = bridge.token(self.headers.get('Authorization', ''))
                if data.get('jsonrpc') != '2.0' or not isinstance(data.get('method'), str) or not isinstance(data.get('params', {}), dict):
                    raise Failure('Invalid JSON-RPC request')
                rpc_id = data.get('id')
                if rpc_id is None:
                    if data['method'] == 'notifications/initialized':
                        return self.send(202, {})
                    raise Failure('Request ID is required')
                if isinstance(rpc_id, bool) or not isinstance(rpc_id, (int, str)):
                    rpc_id = None
                    raise Failure('Invalid request ID')
                is_modern = modern(data, self.headers)
                result = bridge.rpc(data['method'], data.get('params', {}), grant)
                if is_modern:
                    result.update(resultType='complete', _meta={'io.modelcontextprotocol/serverInfo': {'name': 'agent-shell-dot', 'version': '0.2.0'}})
                    if any(k in result for k in ('tools', 'events', 'supportedVersions')):
                        result.update(ttlMs=0, cacheScope='private')
                self.send(200, {'jsonrpc': '2.0', 'id': rpc_id, 'result': result})
            except Failure as exc:
                self.fail(exc, rpc_id)
            except Exception:
                self.send(400, {'error': 'Invalid request'})
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config-dir', type=Path, default=Path.home() / '.config/agent-shell-dot-server/standalone')
    parser.add_argument('--data-dir', type=Path, default=Path.home() / '.local/share/agent-shell-dot/standalone')
    parser.add_argument('--origin', required=True)
    parser.add_argument('--port', type=int, default=18799)
    parser.add_argument('--report-in-chat', action='store_true',
                        help='Ask the subscribed personal conversation to show the request and accepted answer')
    parser.add_argument('--init', action='store_true', help='Create independent keys and exit; never overwrite')
    args = parser.parse_args()
    os.umask(0o077)
    if args.init:
        args.config_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name in ('client.key', 'pairing.key'):
            path = args.config_dir / name
            if not path.exists():
                with path.open('x') as handle:
                    handle.write(secrets.token_urlsafe(48) + '\n')
        print('Independent keys created. Values are not printed. No server started.')
        print(f'Key directory: {args.config_dir}')
        print(f'MCP URL: {args.origin.rstrip("/")}{PREFIX}/mcp')
        print(f'Client URL: {args.origin.rstrip("/")}{PREFIX}/client')
        return
    bridge = Bridge(args.data_dir, args.origin, secret_file(args.config_dir / 'client.key'),
                    secret_file(args.config_dir / 'pairing.key'), report_in_chat=args.report_in_chat)
    stop = threading.Event()
    def worker():
        while not stop.is_set():
            bridge.work_ready.clear()
            try:
                bridge.work_once()
            except Exception:
                print('Dot delivery worker failed; requests retained', flush=True)
            # The timeout services retries/expiry. A newly committed turn wakes us immediately.
            bridge.work_ready.wait(2)
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    server = BoundedServer(('127.0.0.1', args.port), handler_for(bridge))
    try:
        server.serve_forever()
    finally:
        stop.set()
        bridge.work_ready.set()
        server.server_close()
        thread.join(timeout=15)


if __name__ == '__main__':
    main()
