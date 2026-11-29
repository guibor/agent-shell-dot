"""OAuth/PKCE and signed webhook primitives for a single paired conversation."""
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import threading
import time
import uuid
from datetime import datetime
from http.server import ThreadingHTTPServer
from urllib.parse import urlencode, urlsplit
from zoneinfo import ZoneInfo

EVENT = 'agent_shell.message_created'
SCOPE = 'agent_shell.read agent_shell.reply'

class Failure(Exception):
    def __init__(self, message, status=400, rpc=-32602, oauth=None):
        super().__init__(message)
        self.status, self.rpc = status, rpc
        self.oauth = oauth



def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()



def equal(a, b):
    return hmac.compare_digest(str(a).encode(), str(b).encode())



def utc(when=None):
    return datetime.fromtimestamp(when or time.time(), ZoneInfo('UTC')).isoformat()



def text(value, maximum, label):
    if not isinstance(value, str) or not value.strip() or len(value.encode()) > maximum:
        raise Failure(f'Invalid {label}')
    return value.strip()



def secret_file(path):
    p = Path(path)
    if p.stat().st_mode & 0o077:
        raise Failure('Secret files must have mode 0600')
    value = p.read_text().strip()
    if len(value) < 32:
        raise Failure('Secret must contain at least 32 characters')
    return value



def public_address(value):
    address = ipaddress.ip_address(value)
    if not address.is_global or address.is_multicast or address.is_reserved:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        # Exclude NAT64, deprecated site-local and transition mechanisms even
        # on older Python releases whose is_global tables differ.
        return (address in ipaddress.ip_network('2000::/3')
                and address not in ipaddress.ip_network('2001::/23')
                and not (address.ipv4_mapped or address.sixtofour or address.teredo))
    return not any(address in ipaddress.ip_network(n) for n in
                   ('192.0.0.0/24', '192.88.99.0/24'))



class PinnedHTTPS(http.client.HTTPSConnection):
    def connect(self):
        addresses = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM)
        if not addresses or any(not public_address(a[4][0]) for a in addresses):
            raise Failure('Callback must resolve only to public addresses', rpc=-32015)
        family, socktype, proto, _, address = addresses[0]
        raw = socket.socket(family, socktype, proto)
        raw.settimeout(self.timeout)
        try:
            raw.connect(address)
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise



def webhook(url, payload, subscription, event_id):
    parts = urlsplit(url)
    if (parts.scheme != 'https' or not parts.hostname or parts.username or
            parts.password or parts.fragment or parts.port not in (None, 443)):
        raise Failure('Invalid callback URL', rpc=-32015)
    body = json.dumps(payload, separators=(',', ':')).encode()
    if len(body) > 256 * 1024:
        raise Failure('Event too large')
    stamp = str(int(time.time()))
    keys = [subscription['secret']]
    if subscription.get('old_secret') and subscription.get('rotate_until', 0) > time.time():
        keys.append(subscription['old_secret'])
    signatures = []
    for key in keys:
        mac = hmac.new(base64.b64decode(key[6:]),
                       event_id.encode() + b'.' + stamp.encode() + b'.' + body,
                       hashlib.sha256).digest()
        signatures.append('v1,' + base64.b64encode(mac).decode())
    connection = PinnedHTTPS(parts.hostname, 443, timeout=10, context=ssl.create_default_context())
    try:
        connection.request('POST', parts.path + ('?' + parts.query if parts.query else ''), body, {
            'Content-Type': 'application/json', 'webhook-id': event_id,
            'webhook-timestamp': stamp, 'webhook-signature': ' '.join(signatures),
            'X-MCP-Subscription-Id': subscription['id'],
        })
        response = connection.getresponse()
        data = response.read(65537)
        if len(data) > 65536:
            raise Failure('Callback response too large', rpc=-32015)
        return response.status, data
    finally:
        connection.close()



class BoundedServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(24)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        request.settimeout(15)
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()



class Pairing:
    def audit(self, event, detail=''):
        """Bounded, credential-free operational history; callers use fixed labels only."""
        allowed = {
            'oauth_issued': {'authorization_code', 'refresh_token'},
            'oauth_revoked': {''},
            'expired': {'access', 'refresh', 'subscription'},
            'subscription': {'created', 'renewed', 'verification_failed', 'unsubscribed'},
            'request_failed': {'oauth_resource', 'oauth_client', 'oauth_refresh',
                               'oauth_code', 'oauth_access', 'subscription_missing', 'other'},
        }
        if detail not in allowed.get(event, set()):
            raise ValueError('Lifecycle labels must be explicitly allowlisted')
        with self.lock:
            self.db.execute('INSERT INTO lifecycle(created,event,detail) VALUES(?,?,?)',
                            (time.time(), event, detail))
            self.db.execute('DELETE FROM lifecycle WHERE sequence NOT IN '
                            '(SELECT sequence FROM lifecycle ORDER BY sequence DESC LIMIT 1000)')
            self.db.commit()


    def put(self, kind, key, value):
        self.db.execute('INSERT OR REPLACE INTO records VALUES(?,?,?)', (kind, key, json.dumps(value)))
        self.db.commit()


    def get(self, kind, key):
        row = self.db.execute('SELECT value FROM records WHERE kind=? AND id=?', (kind, key)).fetchone()
        return json.loads(row[0]) if row else None


    def delete(self, kind, key):
        self.db.execute('DELETE FROM records WHERE kind=? AND id=?', (kind, key))
        self.db.commit()


    def records(self, kind):
        return [json.loads(r[0]) for r in self.db.execute('SELECT value FROM records WHERE kind=?', (kind,))]


    def token(self, authorization):
        if not authorization.startswith('Bearer '):
            raise Failure('Connect your Dot with OAuth first', 401)
        with self.lock:
            grant = self.get('access', digest(authorization[7:]))
            if not grant or grant['expires'] <= time.time() or not self.get('grant', grant['grant']):
                raise Failure('OAuth access expired or revoked', 401)
            return grant['grant']


    def active_subscriptions(self):
        return [s for s in self.records('subscription') if s['expires'] > time.time()
                and self.get('grant', s['grant'])]


    def metadata(self):
        return {'resource': self.resource, 'authorization_servers': [self.issuer],
                'scopes_supported': SCOPE.split()}


    def oauth_metadata(self):
        return {'issuer': self.issuer, 'authorization_endpoint': self.issuer + '/oauth/authorize',
                'token_endpoint': self.issuer + '/oauth/token',
                'registration_endpoint': self.issuer + '/oauth/register',
                'revocation_endpoint': self.issuer + '/oauth/revoke',
                'authorization_response_iss_parameter_supported': True,
                'response_types_supported': ['code'],
                'grant_types_supported': ['authorization_code', 'refresh_token'],
                'token_endpoint_auth_methods_supported': ['none'],
                'code_challenge_methods_supported': ['S256'], 'scopes_supported': SCOPE.split()}


    def register(self, data):
        redirects = data.get('redirect_uris')
        if not isinstance(redirects, list) or not 1 <= len(redirects) <= 4:
            raise Failure('Invalid redirect_uris')
        for redirect in redirects:
            if not isinstance(redirect, str) or len(redirect) > 512:
                raise Failure('Invalid redirect URI')
            url = urlsplit(redirect)
            if (url.scheme != 'https' or url.netloc != 'chatgpt.com' or url.query or url.fragment or
                not (url.path == '/connector_platform_oauth_redirect' or
                     re.fullmatch(r'/connector/oauth/[A-Za-z0-9_-]+', url.path))):
                raise Failure('Only exact ChatGPT connector redirect URIs are supported')
        if data.get('token_endpoint_auth_method', 'none') != 'none':
            raise Failure('Only public PKCE clients are supported')
        with self.lock:
            existing = next((c for c in self.records('client') if c['redirect_uris'] == redirects), None)
            if existing:
                return existing
            if len(self.records('client')) >= 32:
                raise Failure('Registration limit reached', 429)
            client = {'client_id': secrets.token_urlsafe(24), 'redirect_uris': redirects,
                      'token_endpoint_auth_method': 'none',
                      'grant_types': ['authorization_code', 'refresh_token'], 'response_types': ['code']}
            self.put('client', client['client_id'], client)
            return client


    def authorize_start(self, args):
        with self.lock:
            client = self.get('client', args.get('client_id', ''))
            if not client or args.get('redirect_uri') not in client['redirect_uris']:
                raise Failure('Unknown OAuth client or redirect URI')
            if (args.get('response_type') != 'code' or args.get('code_challenge_method') != 'S256'
                    or args.get('resource') != self.resource
                    or not re.fullmatch(r'[A-Za-z0-9_-]{43}', args.get('code_challenge', ''))
                    or set(args.get('scope', '').split()) != set(SCOPE.split())):
                raise Failure('PKCE S256, correct resource, and both Agent Shell scopes are required')
            text(args.get('state'), 512, 'OAuth state')
            # Expiring login records and a global attempt budget avoid unbounded auth state.
            now = time.time()
            self.prune()
            if len(self.records('login')) >= 50:
                raise Failure('Too many pending connections', 429)
            nonce = secrets.token_urlsafe(32)
            self.put('login', digest(nonce), {'args': args, 'expires': now + 600})
            return nonce


    def authorize_finish(self, nonce, cookie, pairing_key):
        with self.lock:
            if not nonce or not equal(nonce, cookie):
                raise Failure('Connection form expired', 403)
            pending = self.get('login', digest(nonce))
            if not pending or pending['expires'] < time.time():
                raise Failure('Connection form expired', 403)
            attempts = self.get('limits', 'pairing') or {'count': 0, 'expires': time.time() + 300}
            if attempts['expires'] < time.time():
                attempts = {'count': 0, 'expires': time.time() + 300}
            attempts['count'] += 1
            self.put('limits', 'pairing', attempts)
            if attempts['count'] > 15:
                raise Failure('Too many pairing attempts; wait five minutes', 429)
            if not equal(pairing_key, self.pairing_key):
                raise Failure('Incorrect pairing key', 403)
            self.delete('login', digest(nonce))
            code = secrets.token_urlsafe(32)
            self.put('code', digest(code), {**pending['args'], 'expires': time.time() + 120})
            return pending['args']['redirect_uri'] + '?' + urlencode({
                'code': code, 'state': pending['args']['state'], 'iss': self.issuer})


    def exchange(self, args):
        with self.lock:
            if args.get('resource') != self.resource:
                raise Failure('Invalid OAuth resource', oauth='invalid_target')
            client = self.get('client', args.get('client_id', ''))
            if not client:
                raise Failure('Invalid OAuth client', oauth='invalid_client')
            if args.get('grant_type') == 'authorization_code':
                key = digest(args.get('code', ''))
                code = self.get('code', key)
                verifier = args.get('code_verifier', '')
                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
                if (not code or code['expires'] <= time.time() or code['client_id'] != args['client_id']
                        or code['redirect_uri'] != args.get('redirect_uri')
                        or not re.fullmatch(r'[A-Za-z0-9._~-]{43,128}', verifier)
                        or not equal(challenge, code['code_challenge'])):
                    raise Failure('Invalid authorization code or PKCE verifier', oauth='invalid_grant')
                self.delete('code', key)
                grant_id = str(uuid.uuid4())
                self.put('grant', grant_id, {'id': grant_id, 'client_id': args['client_id']})
            elif args.get('grant_type') == 'refresh_token':
                key = digest(args.get('refresh_token', ''))
                old = self.get('refresh', key)
                if (not old or old['expires'] <= time.time() or old['client_id'] != args['client_id']
                        or not self.get('grant', old['grant'])):
                    raise Failure('Invalid refresh token', oauth='invalid_grant')
                grant_id = old['grant']
                self.delete('refresh', key)
            else:
                raise Failure('Unsupported OAuth grant', oauth='unsupported_grant_type')
            access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            base = {'grant': grant_id, 'client_id': args['client_id']}
            self.put('access', digest(access), {**base, 'expires': time.time() + 3600})
            self.put('refresh', digest(refresh), {**base, 'expires': time.time() + 30 * 86400})
            self.audit('oauth_issued', args['grant_type'])
            return {'access_token': access, 'refresh_token': refresh, 'token_type': 'Bearer',
                    'expires_in': 3600, 'scope': SCOPE}


    def revoke(self, token):
        with self.lock:
            grant = self.get('access', digest(token)) or self.get('refresh', digest(token))
            if grant:
                self.audit('oauth_revoked')
                self.delete('grant', grant['grant'])
                for sub in self.records('subscription'):
                    if sub['grant'] == grant['grant']:
                        self.delete('subscription', sub['id'])


    def prune(self):
        for kind in ('login', 'code', 'access', 'refresh', 'subscription'):
            for row in list(self.db.execute('SELECT id,value FROM records WHERE kind=?', (kind,))):
                if json.loads(row['value']).get('expires', 0) <= time.time():
                    if kind in ('access', 'refresh', 'subscription'):
                        self.audit('expired', kind)
                    self.delete(kind, row['id'])


    def subscribe(self, params, grant):
        if params.get('name') != EVENT or params.get('arguments', {}) != {}:
            raise Failure('Unknown event or arguments')
        delivery = params.get('delivery', {})
        if not isinstance(delivery, dict) or delivery.get('mode') != 'webhook':
            raise Failure('Webhook delivery is required')
        url, secret = text(delivery.get('url'), 2048, 'callback URL'), text(delivery.get('secret'), 128, 'signing key')
        try:
            if not secret.startswith('whsec_') or not 24 <= len(base64.b64decode(secret[6:], validate=True)) <= 64:
                raise ValueError()
        except (ValueError, TypeError):
            raise Failure('Invalid webhook signing key')
        ttl = params.get('ttlMs', 24 * 3600 * 1000)
        if ttl is None:
            ttl = 24 * 3600 * 1000
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or ttl <= 0:
            raise Failure('Invalid subscription lifetime')
        expires = time.time() + min(max(ttl / 1000, 60), 24 * 3600)
        sid = 'sub_' + digest('owner\n' + url + '\n' + EVENT + '\n{}')[:32]
        sub = {'id': sid, 'grant': grant, 'url': url, 'secret': secret, 'expires': expires}
        with self.lock:
            old = self.get('subscription', sid)
            if old and old['secret'] != secret:
                sub.update(old_secret=old['secret'], rotate_until=time.time() + 120)
            if self.active_subscriptions() and not old:
                raise Failure('One Dot conversation may subscribe; unsubscribe the previous conversation first', 409)
        challenge = secrets.token_urlsafe(32)
        try:
            status, raw = self.notify(url, {'type': 'verification', 'challenge': challenge}, sub,
                                      'verification_' + str(uuid.uuid4()))
            if not 200 <= status < 300 or not equal(json.loads(raw).get('challenge', ''), challenge):
                raise ValueError()
        except Exception:
            self.audit('subscription', 'verification_failed')
            raise Failure('Callback verification failed', rpc=-32015)
        with self.lock:
            if not self.get('grant', grant):
                raise Failure('Authorization was revoked', 401)
            if any(s['id'] != sid for s in self.active_subscriptions()):
                raise Failure('Another conversation subscribed during verification', 409)
            self.put('subscription', sid, sub)
            self.audit('subscription', 'renewed' if old else 'created')
        return {'id': sid, 'refreshBefore': utc(expires), 'cursor': None, 'truncated': False}
