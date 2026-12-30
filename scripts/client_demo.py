"""Independent standard-library OAuth/OIDC client and RS256 verifier.
Run without --base to start and stop the built MoonBit server automatically.
"""
import argparse
import base64
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from server_test_env import server_environment
from interaction_client import follow_interaction, interaction_form, interaction_id, resume_interaction

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

def unb64(value):
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))

def verify_id_token(token, jwks, issuer, nonce, client_id='demo-web'):
    head, body, signature = token.split('.')
    header, claims = json.loads(unb64(head)), json.loads(unb64(body))
    assert header['alg'] == 'RS256' and 'typ' not in header, header
    key = next(k for k in jwks['keys'] if k['kid'] == header['kid'])
    n, e = int.from_bytes(unb64(key['n']), 'big'), int.from_bytes(unb64(key['e']), 'big')
    sig = unb64(signature)
    width = (n.bit_length() + 7) // 8
    assert len(sig) == width and int.from_bytes(sig, 'big') < n
    encoded = pow(int.from_bytes(sig, 'big'), e, n).to_bytes(width, 'big')
    digest = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256((head + '.' + body).encode()).digest()
    expected = b'\x00\x01' + b'\xff' * (width - len(digest) - 3) + b'\x00' + digest
    assert encoded == expected, 'RS256 signature mismatch'
    assert claims['iss'] == issuer and claims['aud'] == client_id
    assert claims.get('nonce') == nonce and claims['sub'] == 'demo-user'
    assert claims['iat'] <= time.time() + 5 < claims['exp']
    return claims

class Client:
    def __init__(self, base):
        self.base = base
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), NoRedirect())
    def request(self, path, form=None, headers=None):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        h = dict(headers or {})
        if data is not None: h['Content-Type'] = 'application/x-www-form-urlencoded'
        req = urllib.request.Request(self.base + path, data=data, headers=h)
        try: response = self.opener.open(req, timeout=30)
        except urllib.error.HTTPError as error: response = error
        with response:
            body = response.read().decode()
            return response.status, body, response.headers
    def interaction_page(self, response):
        return follow_interaction(self.base, response,
            lambda url: self.request(urllib.parse.urlsplit(url).path))
    def start(self, extra='', scope='openid profile email', prompt=None):
        verifier = b64(secrets.token_bytes(32))
        params = dict(client_id='demo-web', redirect_uri='http://127.0.0.1:8080/callback',
            response_type='code', scope=scope,
            code_challenge=b64(hashlib.sha256(verifier.encode()).digest()),
            code_challenge_method='S256', state=secrets.token_urlsafe(16), nonce=secrets.token_urlsafe(16))
        if prompt is not None: params['prompt'] = prompt
        _, html, _ = self.interaction_page(
            self.request('/auth?' + urllib.parse.urlencode(params) + extra))
        return params, verifier, interaction_id(html)
    def login(self, interaction, password='demo-password', consent='yes', username='alice'):
        action = '/interaction/' + interaction
        status, page, _ = self.request(action)
        if status != 200: return status, page, {}
        _, prompt = interaction_form(page)
        return resume_interaction(self.base,
            self.request(action, dict(prompt=prompt, username=username,
                password=password, consent=consent), {'Origin': self.base}),
            lambda url: self.request(urllib.parse.urlsplit(url).path))
    def exchange(self, code, verifier, **updates):
        form = dict(grant_type='authorization_code', client_id='demo-web', code=code,
            redirect_uri='http://127.0.0.1:8080/callback', code_verifier=verifier)
        form.update(updates)
        status, body, _ = self.request('/token', form)
        return status, json.loads(body)

    def start_for(self, client_id, redirect_uri, scope):
        verifier = b64(secrets.token_bytes(32))
        params = dict(client_id=client_id, redirect_uri=redirect_uri, response_type='code',
            scope=scope, code_challenge=b64(hashlib.sha256(verifier.encode()).digest()),
            code_challenge_method='S256', state=secrets.token_urlsafe(16), nonce=secrets.token_urlsafe(16))
        status, html, _ = self.interaction_page(
            self.request('/auth?' + urllib.parse.urlencode(params)))
        return status, html, params, verifier
    def exchange_for(self, client_id, redirect_uri, code, verifier):
        status, body, _ = self.request('/token', dict(grant_type='authorization_code',
            client_id=client_id, redirect_uri=redirect_uri, code=code, code_verifier=verifier))
        return status, json.loads(body)

def scenario_m2(base):
    """Multiple configured accounts and clients, plus per-client isolation."""
    checks = []
    web = ('demo-web', 'http://127.0.0.1:8080/callback')
    app = ('demo-app', 'http://127.0.0.1:8081/callback')
    profiles = {}
    for username, password in (('alice', 'demo-password'), ('bob', 'bob-password')):
        client = Client(base)
        status, html, _, verifier = client.start_for(web[0], web[1], 'openid profile email')
        assert status == 200, (status, html)
        interaction = interaction_id(html)
        status, _, headers = client.login(interaction, password=password, username=username)
        assert status == 303, (username, status)
        code = urllib.parse.parse_qs(urllib.parse.urlparse(headers['Location']).query)['code'][0]
        status, tokens = client.exchange_for(web[0], web[1], code, verifier)
        assert status == 200, (username, tokens)
        status, body, _ = client.request('/me',
            headers={'Authorization': 'Bearer ' + tokens['access_token']})
        assert status == 200
        profiles[username] = json.loads(body)
    assert profiles['alice']['sub'] == 'demo-user'
    assert profiles['alice']['name'] == 'Alice (local demo)'
    assert profiles['alice']['email'] == 'alice@example.test'
    assert profiles['bob']['sub'] == 'demo-user-bob'
    assert profiles['bob']['name'] == 'Bob (local demo)'
    assert profiles['bob']['email'] == 'bob@example.test'
    assert profiles['bob']['email_verified'] is True
    assert profiles['alice']['sub'] != profiles['bob']['sub']
    checks.append('two accounts get distinct subjects and profiles')
    client = Client(base)
    status, html, _, verifier = client.start_for(app[0], app[1], 'openid profile')
    assert status == 200, (status, html)
    interaction = interaction_id(html)
    status, _, headers = client.login(interaction, username='alice')
    assert status == 303
    code = urllib.parse.parse_qs(urllib.parse.urlparse(headers['Location']).query)['code'][0]
    status, tokens = client.exchange_for(app[0], app[1], code, verifier)
    assert status == 200, tokens
    status, body, _ = client.request('/me',
        headers={'Authorization': 'Bearer ' + tokens['access_token']})
    info = json.loads(body)
    assert info['sub'] == 'demo-user' and info['name'] == 'Alice (local demo)'
    assert 'email' not in info, info
    checks.append('second client uses its own redirect URI and scope')
    verifier = b64(secrets.token_bytes(32))
    params = dict(client_id=app[0], redirect_uri=app[1], response_type='code',
        scope='openid profile email', code_challenge=b64(hashlib.sha256(verifier.encode()).digest()),
        code_challenge_method='S256')
    status, _, headers = client.request('/auth?' + urllib.parse.urlencode(params))
    # RFC 6749 §4.1.2.1: a trusted client learns about a parameter error through
    # its own redirect_uri, so the answer is a redirect and not a local 400.
    location = urllib.parse.urlparse(headers['Location'])
    assert status == 303 and (location.netloc, location.path) == ('127.0.0.1:8081', '/callback'), (status, location)
    error = urllib.parse.parse_qs(location.query)
    assert error['error'] == ['invalid_scope'] and 'code' not in error, error
    checks.append('unregistered scope refused per client through its redirect')
    client = Client(base)
    status, html, _, verifier = client.start_for(web[0], web[1], 'openid profile')
    interaction = interaction_id(html)
    status, _, headers = client.login(interaction)
    code = urllib.parse.parse_qs(urllib.parse.urlparse(headers['Location']).query)['code'][0]
    status, _ = client.exchange_for(app[0], web[1], code, verifier)
    assert status == 400, 'cross-client exchange was accepted'
    status, _ = client.exchange_for(web[0], web[1], code, verifier)
    assert status == 400, 'code survived a cross-client attempt'
    checks.append('cross-client code exchange refused and code consumed')
    status, body, _ = client.request('/.well-known/openid-configuration')
    metadata = json.loads(body)
    assert 'email' in metadata['scopes_supported']
    checks.append('discovery follows configuration')
    # Confidential client: HTTP Basic credentials at the token endpoint.
    conf_redirect = 'http://127.0.0.1:8082/callback'

    def confidential_code():
        holder = Client(base)
        status, html, _, verifier = holder.start_for('demo-confidential', conf_redirect, 'openid profile')
        assert status == 200, (status, html)
        interaction = interaction_id(html)
        status, _, headers = holder.login(interaction)
        assert status == 303, status
        code = urllib.parse.parse_qs(urllib.parse.urlparse(headers['Location']).query)['code'][0]
        return holder, code, verifier

    holder, code, verifier = confidential_code()
    basic = base64.b64encode(b'demo-confidential:demo-secret').decode()
    status, body, _ = holder.request('/token', dict(grant_type='authorization_code',
        redirect_uri=conf_redirect, code=code, code_verifier=verifier),
        {'Authorization': 'Basic ' + basic})
    assert status == 200, (status, body)
    checks.append('confidential client authenticates with Basic')
    holder, code, verifier = confidential_code()
    wrong = base64.b64encode(b'demo-confidential:wrong-secret').decode()
    status, body, _ = holder.request('/token', dict(grant_type='authorization_code',
        redirect_uri=conf_redirect, code=code, code_verifier=verifier),
        {'Authorization': 'Basic ' + wrong})
    assert status == 401, (status, body)
    checks.append('wrong client secret rejected with 401')
    client = Client(base)
    status, html, _, verifier = client.start_for(web[0], web[1], 'openid profile')
    interaction = interaction_id(html)
    status, _, headers = client.login(interaction)
    code = urllib.parse.parse_qs(urllib.parse.urlparse(headers['Location']).query)['code'][0]
    status, body, _ = client.request('/token', dict(grant_type='authorization_code',
        client_id=web[0], redirect_uri=web[1], code=code, code_verifier=verifier,
        client_secret='anything'))
    assert status == 401, (status, body)
    checks.append('public client refuses a secret')
    return checks

def scenario_m4(base):
    """Refresh rotation, replay handling and revocation over HTTP."""
    checks = []
    client = Client(base)
    _, verifier, interaction = client.start(
        scope='openid profile email offline_access', prompt='consent')
    status, _, headers = client.login(interaction)
    assert status == 303
    code = urllib.parse.parse_qs(urllib.parse.urlparse(headers['Location']).query)['code'][0]
    status, tokens = client.exchange(code, verifier)
    assert status == 200 and 'refresh_token' in tokens, tokens
    checks.append('code exchange issues a refresh token')
    status, body, _ = client.request('/token', dict(grant_type='refresh_token',
        client_id='demo-web', refresh_token=tokens['refresh_token']))
    rotated = json.loads(body)
    assert status == 200 and rotated['refresh_token'] != tokens['refresh_token'], (status, body)
    assert rotated['scope'] == tokens['scope']
    checks.append('refresh rotates within the granted scope')
    status, body, _ = client.request('/token', dict(grant_type='refresh_token',
        client_id='demo-web', refresh_token=tokens['refresh_token']))
    assert status == 400, (status, body)
    status, body, _ = client.request('/token', dict(grant_type='refresh_token',
        client_id='demo-web', refresh_token=rotated['refresh_token']))
    assert status == 400, 'rotated token survived a replay'
    checks.append('refresh replay revokes the token family')
    status, _, _ = client.request('/token/revocation', dict(token=rotated['access_token'],
        token_type_hint='access_token', client_id='demo-web'))
    assert status == 200
    assert client.request('/me',
        headers={'Authorization': 'Bearer ' + rotated['access_token']})[0] == 401
    checks.append('revocation takes effect for UserInfo')
    return checks

def scenario(base, password):
    client = Client(base)
    status, body, _ = client.request('/.well-known/openid-configuration', headers={'Host': 'evil.example'})
    metadata = json.loads(body)
    assert status == 200 and metadata['issuer'] == base
    assert set(metadata['grant_types_supported']) == {'implicit', 'authorization_code', 'refresh_token',
        'client_credentials', 'urn:ietf:params:oauth:grant-type:device_code',
        'urn:openid:params:grant-type:ciba',
        'urn:ietf:params:oauth:grant-type:token-exchange',
        'urn:ietf:params:oauth:grant-type:pre-authorized_code'}, metadata['grant_types_supported']
    assert metadata['backchannel_token_delivery_modes_supported'] == ['poll']
    assert metadata['backchannel_authentication_endpoint'] == base + '/backchannel'
    status, body, _ = client.request('/jwks')
    jwks = json.loads(body)
    assert status == 200 and set(jwks['keys'][0]) == {'kty', 'n', 'e', 'use', 'alg', 'kid'}
    params, verifier, interaction = client.start()
    # Incorrect credentials and cross-browser attempts cannot obtain a code.
    assert client.login(interaction, password='incorrect')[0] == 400
    assert Client(base).login(interaction, password=password)[0] == 400
    assert client.request('/interaction/' + interaction,
        dict(prompt='login', username='alice', password=password, consent='yes'),
        {'Origin': 'https://evil.example'})[0] == 400
    status, _, headers = client.login(interaction, password=password)
    assert status == 303
    location = urllib.parse.urlparse(headers['Location'])
    assert location.netloc == '127.0.0.1:8080' and location.path == '/callback'
    callback = urllib.parse.parse_qs(location.query)
    assert callback['state'] == [params['state']]
    code = callback['code'][0]
    status, tokens = client.exchange(code, verifier)
    assert status == 200 and tokens['token_type'] == 'Bearer'
    claims = verify_id_token(tokens['id_token'], jwks, base, params['nonce'])
    status, body, _ = client.request('/me', headers={'Authorization': 'Bearer ' + tokens['access_token']})
    info = json.loads(body)
    assert status == 200 and info['sub'] == claims['sub'] and info['email'] == 'alice@example.test'
    assert client.request('/me', headers={'Authorization': 'Bearer invalid'})[0] == 401
    # Tampering is rejected by independent client verification.
    parts = tokens['id_token'].split('.')
    changed = dict(claims, sub='attacker')
    tampered = parts[0] + '.' + b64(json.dumps(changed).encode()) + '.' + parts[2]
    try: verify_id_token(tampered, jwks, base, params['nonce'])
    except AssertionError: pass
    else: raise AssertionError('Tampered ID Token accepted')
    assert client.exchange(code, verifier)[0] == 400
    assert client.request('/me', headers={'Authorization': 'Bearer ' + tokens['access_token']})[0] == 401
    checks = ['login+consent', 'state+nonce', 'S256 exchange', 'independent RS256+claims verification',
        'UserInfo with issued access token', 'wrong password', 'browser binding', 'Origin rejection',
        'tampered JWT rejection', 'code replay rejection and access revocation']
    for override, expected in [({'code_verifier': b64(secrets.token_bytes(32))}, 400),
                               ({'client_id': 'other'}, 401),
                               ({'redirect_uri': 'https://evil.example/callback'}, 400)]:
        # A fresh browser has no session, so this flow still starts at the login
        # form instead of being approved by SSO.
        fresh = Client(base)
        _, v, i = fresh.start()
        status, _, h = fresh.login(i, password=password)
        assert status == 303
        c = urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)['code'][0]
        # An unknown client fails client authentication (401); a wrong verifier
        # or redirect fails the grant binding (400). Either way the code burns.
        assert fresh.exchange(c, v, **override)[0] == expected
        assert fresh.exchange(c, v)[0] == 400
    checks += ['wrong verifier rejection', 'client binding', 'redirect binding', 'failed code consumed']
    denier = Client(base)
    _, _, i = denier.start()
    status, _, h = denier.login(i, password=password, consent='no')
    assert status == 303 and 'error=access_denied' in h['Location'] and 'code=' not in h['Location']
    assert client.request('/auth?client_id=demo-web&client_id=evil')[0] == 400
    checks += ['consent denial', 'duplicate parameter rejection']
    checks += scenario_m2(base)
    checks += scenario_m4(base)
    return dict(milestone='M4', input=params, token_request=dict(grant_type='authorization_code',
        client_id='demo-web', code=code, code_verifier=verifier, redirect_uri=params['redirect_uri']),
        token_response=tokens, independently_verified_claims=claims, userinfo=info, checks=checks,
        note='Captured from a real local run. Access token was revoked by replay test; signing key is ephemeral. Not reusable credentials.')

def main():
    if not __debug__:
        raise SystemExit('Python assertions are disabled; remove -O / PYTHONOPTIMIZE before running this check.')
    parser = argparse.ArgumentParser()
    parser.add_argument('--base', help='Use an already-running loopback server')
    parser.add_argument('--report', help='Write actual run evidence JSON')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    password = os.environ.get('MOON_OIDC_DEMO_PASSWORD', 'demo-password') if args.base else 'demo-password'
    process = None
    with tempfile.TemporaryDirectory(prefix='moon-oidc-demo-') as data_dir, tempfile.TemporaryFile() as log:
        try:
            base = args.base
            if base is None:
                with socket.socket() as probe:
                    probe.bind(('127.0.0.1', 0)); port = probe.getsockname()[1]
                base = f'http://127.0.0.1:{port}'
                directory = root / '_build/native/debug/build/cmd/server'
                # MoonBit uses .exe for Native artifacts on Unix toolchains too.
                binary = next((directory / name for name in ('server.exe', 'server')
                               if (directory / name).is_file()), None)
                if binary is None:
                    raise SystemExit('Run moon build --target native first')
                process = subprocess.Popen([str(binary)], cwd=root,
                    env=server_environment(root, MOON_OIDC_PORT=port,
                        MOON_OIDC_DATA=data_dir), stdout=log, stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
                deadline = time.monotonic() + 90
                while True:
                    if process.poll() is not None:
                        log.seek(0); raise RuntimeError(log.read().decode(errors='replace'))
                    try:
                        if Client(base).request('/health')[0] == 200: break
                    except (OSError, urllib.error.URLError): pass
                    if time.monotonic() > deadline: raise TimeoutError('Server did not start')
                    time.sleep(0.2)
            assert re.fullmatch(r'http://127\.0\.0\.1:[0-9]+', base), 'Use loopback demo only'
            report = scenario(base, password)
            if args.base:
                report['note'] = ('Captured from the explicitly selected existing server. '
                    'Replay and revocation tests change its test credentials; its keys are not temporary.')
            if args.report:
                Path(args.report).parent.mkdir(parents=True, exist_ok=True)
                Path(args.report).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
            print('PASS: authorization code + PKCE login, multi-user and multi-client profiles')
            for check in report['checks']: print('  PASS', check)
            print('Verified identity:', report['userinfo'])
            print('Checks:', len(report['checks']))
        finally:
            if process:
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: process.kill(); process.wait()

if __name__ == '__main__': main()
