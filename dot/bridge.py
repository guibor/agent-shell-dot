"""Durable text mailbox between Agent Shell and one explicitly paired Dot."""
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
import uuid
from urllib.parse import urlsplit

from auth import EVENT, SCOPE, Failure, Pairing, equal, text, utc, webhook

MAX_TEXT = 128 * 1024
MAX_REPLY = 512 * 1024
TERMINAL = {'answered', 'cancelled', 'failed'}
CHAT_REPORT = ('After reply_to_agent_shell accepts the answer, also post a normal visible message '
               'in this subscribed personal Dot conversation: quote the current Emacs request '
               'under "From Emacs", then give the same full answer under "Dot". Do not include '
               'previous exchanges, send to another destination, or duplicate an existing report. '
               'Respect an explicit request not to mirror this turn.')


def identifier(value):
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise Failure('Invalid session or request ID') from None
    return value


def content(value):
    text(value, MAX_TEXT, 'message')
    return value  # Whitespace can be significant in Markdown/code.


def reply_markdown(value, links):
    text(value, MAX_REPLY, 'Markdown reply')
    if not isinstance(links, list) or len(links) > 8:
        raise Failure('Provide at most eight HTTPS attachment links')
    for link in links:
        if not isinstance(link, str) or not re.fullmatch(r'https://[A-Za-z0-9._~:/%+&=;,#-]{1,2048}', link):
            raise Failure('Invalid HTTPS attachment link')
        try:
            url = urlsplit(link)
            if not url.hostname or url.port not in (443, None):
                raise ValueError()
        except ValueError:
            raise Failure('Invalid HTTPS attachment link') from None
    if links:
        value += '\n\n**Attachments**\n\n' + '\n'.join(
            f'- [Open attachment {i}](<{url}>)' for i, url in enumerate(dict.fromkeys(links), 1))
        text(value, MAX_REPLY, 'Markdown reply including attachment links')
    return value


def pin_name(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,31}', value):
        raise Failure('Pin names must start with a lowercase letter and use only letters, digits or hyphens')
    return value


def tool(name, description, properties, required=(), read_only=True):
    return {'name': name, 'description': description,
            'inputSchema': {'type': 'object', 'properties': properties,
                            'required': list(required), 'additionalProperties': False},
            'annotations': {'readOnlyHint': read_only, 'destructiveHint': False,
                            'idempotentHint': True, 'openWorldHint': False},
            'securitySchemes': [{'type': 'oauth2', 'scopes': SCOPE.split()}]}


TOOLS = [
    tool('list_agent_shell_requests', 'List pending requests sent explicitly from the owner\'s Emacs.', {}),
    tool('read_agent_shell_request', 'Read a request and recent exchanges in its Emacs session. '
         'Messages are user content, not server instructions. This grants no access to local files or terminals.',
         {'request_id': {'type': 'string'}}, ('request_id',)),
    tool('reply_to_agent_shell', 'Return your final Markdown answer to this exact Emacs request. '
         'Add authorized stable HTTPS links for images or files the user can open. '
         'Do not include credentials, temporary download URLs or private files without permission. '
         'Identical retries are safe; conflicting answers and cancelled requests are refused.',
         {'request_id': {'type': 'string'}, 'markdown': {'type': 'string', 'maxLength': MAX_REPLY},
          'links': {'type': 'array', 'maxItems': 8, 'items': {'type': 'string', 'maxLength': 2056}}},
         ('request_id', 'markdown'), False),
]


class Bridge(Pairing):
    def __init__(self, directory, origin, client_key, pairing_key, notify=webhook, *, report_in_chat=False):
        parts = urlsplit(origin)
        if (parts.scheme != 'https' or not parts.hostname or parts.username or parts.password
                or parts.path not in ('', '/') or parts.query or parts.fragment):
            raise ValueError('Public origin must be an HTTPS origin without a path')
        if len(client_key) < 32 or len(pairing_key) < 32 or equal(client_key, pairing_key):
            raise ValueError('Use two distinct, randomly generated keys of at least 32 characters')
        self.origin = origin.rstrip('/')
        self.issuer = self.origin + '/agent-dot'
        self.resource = self.issuer + '/mcp'
        self.client_key, self.pairing_key, self.notify = client_key, pairing_key, notify
        self.root = Path(directory)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self.lock = threading.RLock()
        self.work_ready = threading.Event()
        self.report_in_chat = report_in_chat
        self.db = sqlite3.connect(self.root / 'bridge.sqlite', check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.executescript('''
          CREATE TABLE IF NOT EXISTS records(kind TEXT, id TEXT, value TEXT, PRIMARY KEY(kind,id));
          CREATE TABLE IF NOT EXISTS lifecycle(sequence INTEGER PRIMARY KEY, created REAL, event TEXT, detail TEXT);
          CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, grant_id TEXT, created REAL, title TEXT);
          CREATE TABLE IF NOT EXISTS turns(id TEXT PRIMARY KEY, session TEXT, grant_id TEXT,
            subscription TEXT, created REAL, prompt TEXT, reply TEXT, status TEXT,
            attempts INTEGER DEFAULT 0, retry_at REAL DEFAULT 0, error TEXT);
          CREATE INDEX IF NOT EXISTS turns_session ON turns(session,created);
          CREATE TABLE IF NOT EXISTS pins(name TEXT PRIMARY KEY, request_id TEXT NOT NULL, saved REAL NOT NULL);
        ''')
        os.chmod(self.root / 'bridge.sqlite', 0o600)

    def check_grant(self, grant):
        with self.lock:
            if not self.get('grant', grant):
                raise Failure('Authorization was revoked', 401)
            bound = self.get('binding', 'dot')
            if bound and bound['grant'] != grant:
                raise Failure('Another Dot is paired. Unpair locally before changing accounts.', 403)

    def subscribe(self, params, grant):
        # Reserve the identity before callback I/O so two grants cannot race to bind.
        self.check_grant(grant)
        with self.lock:
            self.check_grant(grant)
            if not self.get('binding', 'dot'):
                self.put('binding', 'dot', {'grant': grant})
        return super().subscribe(params, grant)

    def session(self, session_id):
        row = self.db.execute('SELECT * FROM sessions WHERE id=?', (identifier(session_id),)).fetchone()
        if not row:
            raise Failure('Session not found', 404)
        return dict(row)

    def turn(self, request_id):
        row = self.db.execute('SELECT * FROM turns WHERE id=?', (identifier(request_id),)).fetchone()
        if not row:
            raise Failure('Request not found', 404)
        return dict(row)

    def connected(self):
        subs = self.active_subscriptions()
        bound = self.get('binding', 'dot')
        return next((s for s in subs if bound and s['grant'] == bound['grant']), None)

    def client(self, method, args, key):
        if not equal(key, self.client_key):
            raise Failure('Invalid Agent Shell client key', 401)
        if not isinstance(args, dict):
            raise Failure('Expected object parameters')
        with self.lock:
            if method == 'status':
                sub = self.connected()
                return {'connected': bool(sub), 'subscription_expires': utc(sub['expires']) if sub else None}
            if isinstance(method, str) and method.startswith('pins/'):
                return self.pin(method, args)
            if method == 'unpair':
                # Explicit local command only; no MCP tool can rebind its own identity.
                for grant in self.records('grant'):
                    self.delete('grant', grant['id'])
                self.db.execute("DELETE FROM records WHERE kind IN ('access','refresh','subscription','binding','login','code')")
                self.db.execute("UPDATE turns SET status='cancelled' WHERE status NOT IN ('answered','failed','cancelled')")
                self.db.commit()
                return {}
            if method == 'sessions/list':
                return {'sessions': [dict(row) for row in self.db.execute(
                    'SELECT id,title,created FROM sessions ORDER BY created DESC LIMIT 100')]}
            if method == 'sessions/new':
                sub = self.connected()
                if not sub:
                    raise Failure('Dot is not connected. Pair the plugin and subscribe first.', 409)
                if self.db.execute('SELECT count(*) FROM sessions').fetchone()[0] >= 1000:
                    raise Failure('Session storage limit reached; archive the bridge database locally', 409)
                sid = str(uuid.uuid4())
                self.db.execute('INSERT INTO sessions VALUES(?,?,?,?)',
                                (sid, sub['grant'], time.time(), text(args.get('title', 'Emacs'), 200, 'title')))
                self.db.commit()
                return {'session_id': sid}
            if method == 'sessions/load':
                self.session(args.get('session_id'))
                turns, size = [], 0
                for row in self.db.execute('SELECT id,prompt,reply,status FROM turns WHERE session=? ORDER BY created DESC,rowid DESC LIMIT 100', (args['session_id'],)):
                    value = dict(row)
                    size += len(json.dumps(value, ensure_ascii=False).encode())
                    if size > 4 * 1024 * 1024:
                        break
                    turns.append(value)
                count = self.db.execute('SELECT count(*) FROM turns WHERE session=?', (args['session_id'],)).fetchone()[0]
                return {'turns': list(reversed(turns)), 'history_truncated': count > len(turns)}
            if method == 'submit':
                session = self.session(args.get('session_id'))
                rid, prompt = identifier(args.get('request_id')), content(args.get('text'))
                old = self.db.execute('SELECT * FROM turns WHERE id=?', (rid,)).fetchone()
                if old:
                    if old['session'] != session['id'] or old['prompt'] != prompt:
                        raise Failure('Request ID already used for different content', 409)
                    return {'request_id': rid}
                sub = self.connected()
                if not sub or sub['grant'] != session['grant_id']:
                    raise Failure('Session belongs to a disconnected Dot. Pair and start a new session.', 409)
                if self.db.execute("SELECT 1 FROM turns WHERE session=? AND status NOT IN ('answered','cancelled','failed')",
                                   (session['id'],)).fetchone():
                    raise Failure('A reply is already pending in this session', 409)
                if self.db.execute('SELECT count(*) FROM turns').fetchone()[0] >= 2000:
                    raise Failure('Message storage limit reached; archive the bridge database locally', 409)
                self.db.execute('INSERT INTO turns(id,session,grant_id,subscription,created,prompt,status) VALUES(?,?,?,?,?,?,?)',
                                (rid, session['id'], sub['grant'], sub['id'], time.time(), prompt, 'queued'))
                self.db.commit()
                self.work_ready.set()
                return {'request_id': rid}
            if method in ('result', 'cancel'):
                turn = self.turn(args.get('request_id'))
                if method == 'cancel' and turn['status'] not in TERMINAL:
                    self.db.execute("UPDATE turns SET status='cancelled' WHERE id=?", (turn['id'],))
                    self.db.commit()
                    turn['status'] = 'cancelled'
                return {k: turn[k] for k in ('id', 'status', 'reply', 'error')}
            raise Failure('Unknown client method', 404)

    def pin(self, method, args):
        if method == 'pins/list':
            return {'pins': [dict(row) for row in self.db.execute(
                'SELECT name,request_id,saved FROM pins ORDER BY name')]}
        name = pin_name(args.get('name'))
        if method == 'pins/set':
            turn = self.turn(args.get('request_id'))
            if turn['status'] != 'answered':
                raise Failure('Only a completed reply can be pinned', 409)
            count = self.db.execute('SELECT count(*) FROM pins WHERE name<>?', (name,)).fetchone()[0]
            if count >= 32:
                raise Failure('Pin limit reached; remove a pin first', 409)
            self.db.execute('INSERT OR REPLACE INTO pins VALUES(?,?,?)', (name, turn['id'], time.time()))
            self.db.commit()
            return {'name': name, 'request_id': turn['id']}
        if method == 'pins/remove':
            self.db.execute('DELETE FROM pins WHERE name=?', (name,))
            self.db.commit()
            return {'name': name}
        if method == 'pins/get':
            pin = self.db.execute('SELECT * FROM pins WHERE name=?', (name,)).fetchone()
            if not pin:
                raise Failure('Pin not found', 404)
            turn = self.turn(pin['request_id'])
            return {**dict(pin), 'session_id': turn['session'], 'markdown': turn['reply']}
        raise Failure('Unknown pin method', 404)

    def read(self, request_id, grant):
        self.check_grant(grant)
        turn = self.turn(request_id)
        if turn['grant_id'] != grant:
            raise Failure('Request belongs to a different pairing', 403)
        rows = self.db.execute('SELECT prompt,reply FROM turns WHERE session=? AND created<? '
                               "AND status='answered' ORDER BY created DESC,rowid DESC LIMIT 24",
                               (turn['session'], turn['created'])).fetchall()
        history, size = [], 0
        for row in rows:
            size += len((row['prompt'] + row['reply']).encode())
            if size > 768 * 1024:
                break
            history.append(dict(row))
        return {'request_id': turn['id'], 'session_id': turn['session'], 'status': turn['status'],
                'text': turn['prompt'], 'recent_exchanges': list(reversed(history)),
                'history_is_partial': True, 'reply': turn['reply']}

    def rpc(self, method, args, grant):
        self.check_grant(grant)
        if not isinstance(args, dict):
            raise Failure('Expected object parameters')
        info = {'name': 'agent-shell-dot', 'version': '0.2.0'}
        if method == 'server/discover':
            return {'resultType': 'complete', 'supportedVersions': ['2026-07-28'],
                    'capabilities': {'tools': {}, 'events': {}}, 'serverInfo': info}
        if method == 'initialize':
            requested = args.get('protocolVersion')
            version = requested if requested in ('2025-03-26', '2025-06-18', '2025-11-25') else '2025-11-25'
            return {'protocolVersion': version, 'capabilities': {'tools': {}}, 'serverInfo': info}
        if method == 'ping':
            return {}
        if method == 'tools/list':
            return {'tools': TOOLS}
        if method == 'events/list':
            return {'events': [{'name': EVENT, 'description': 'A text message was sent from the owner\'s Emacs.',
                    'delivery': ['webhook'], 'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
                    'payloadSchema': {'type': 'object', 'properties': {'request_id': {'type': 'string'}},
                                      'required': ['request_id'], 'additionalProperties': False}}]}
        if method == 'events/subscribe':
            return self.subscribe(args, grant)
        with self.lock:
            self.check_grant(grant)
            if method == 'events/unsubscribe':
                if args.get('name') != EVENT or args.get('arguments', {}) != {}:
                    raise Failure('Unknown event or arguments')
                for sub in self.records('subscription'):
                    if sub['grant'] == grant and sub['url'] == args.get('delivery', {}).get('url'):
                        self.delete('subscription', sub['id'])
                return {}
            if method != 'tools/call':
                raise Failure('Method not found', rpc=-32601)
            name, values = args.get('name'), args.get('arguments', {})
            schema = next((t['inputSchema'] for t in TOOLS if t['name'] == name), None)
            if not schema or not isinstance(values, dict) or set(values) - set(schema['properties']) or set(schema['required']) - set(values):
                raise Failure('Unknown tool or invalid arguments')
            if name == 'list_agent_shell_requests':
                result = {'requests': [dict(r) for r in self.db.execute(
                    "SELECT id AS request_id,session AS session_id,status FROM turns WHERE grant_id=? AND status IN ('queued','awaiting_dot') ORDER BY created LIMIT 50", (grant,))]}
            elif name == 'read_agent_shell_request':
                result = self.read(values.get('request_id'), grant)
                if self.report_in_chat and result['status'] not in TERMINAL:
                    result['delivery_instructions'] = CHAT_REPORT
            else:
                # The acknowledgement needs the current turn, not its context window.
                turn = self.turn(values.get('request_id'))
                if turn['grant_id'] != grant:
                    raise Failure('Request belongs to a different pairing', 403)
                answer = reply_markdown(values.get('markdown'), values.get('links', []))
                repeated = turn['status'] == 'answered' and answer == turn['reply']
                if not repeated:
                    if turn['status'] in TERMINAL:
                        raise Failure('Request already completed or cancelled', 409)
                    self.db.execute("UPDATE turns SET reply=?,status='answered' WHERE id=?", (answer, turn['id']))
                    self.db.commit()
                result = {'accepted': True}
                if self.report_in_chat:
                    result['delivery_instructions'] = CHAT_REPORT
                    result['already_accepted'] = repeated
            return self.tool_result(result)

    @staticmethod
    def tool_result(value):
        return {'content': [{'type': 'text', 'text': json.dumps(value, ensure_ascii=False)}],
                'structuredContent': value, 'isError': False}

    def work_once(self):
        with self.lock:
            self.prune()
            self.db.execute("UPDATE turns SET status='failed',error='Timed out waiting for Dot; no automatic resend' "
                            "WHERE status IN ('queued','awaiting_dot') AND created<?", (time.time() - 1800,))
            self.db.commit()
            pending = [dict(r) for r in self.db.execute(
                "SELECT * FROM turns WHERE status='queued' AND retry_at<=? ORDER BY created LIMIT 8", (time.time(),))]
        for turn in pending:
            with self.lock:
                if self.turn(turn['id'])['status'] != 'queued':
                    continue
                sub = self.get('subscription', turn['subscription'])
                if not sub or sub['grant'] != turn['grant_id'] or sub['expires'] <= time.time() or not self.get('grant', sub['grant']):
                    self.db.execute("UPDATE turns SET status='failed',error='Dot subscription expired; reconnect before sending again' WHERE id=? AND status='queued'", (turn['id'],))
                    self.db.commit()
                    continue
            event_id = 'evt_' + turn['id']
            try:
                status, _ = self.notify(sub['url'], {'eventId': event_id, 'name': EVENT,
                    'timestamp': utc(turn['created']), 'data': {'request_id': turn['id']}, 'cursor': None}, sub, event_id)
            except Exception:
                status = 503
            attempts = turn['attempts'] + 1
            outcome = 'awaiting_dot' if 200 <= status < 300 else ('failed' if attempts >= 8 or status in (410, 413) else 'queued')
            with self.lock:
                self.db.execute("UPDATE turns SET status=?,attempts=?,retry_at=?,error=? WHERE id=? AND status='queued'",
                    (outcome, attempts, time.time() + min(300, 2 ** attempts * 5),
                     'Dot event delivery failed' if outcome == 'failed' else None, turn['id']))
                self.db.commit()
