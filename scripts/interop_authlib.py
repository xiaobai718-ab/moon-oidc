"""Interoperate with a maintained third-party OIDC client library (Authlib).

Starts the provider, then uses Authlib's OAuth2Session with PKCE to obtain a
code, exchange it, verify the ID Token with Authlib's JOSE support against the
published JWKS, call UserInfo, refresh and revoke. This checks that a library
written by someone else can talk to MoonOIDC; it is not a MoonBit client test.
"""
import base64
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from authlib.integrations.requests_client import OAuth2Session
from authlib.jose import JsonWebKey, JsonWebToken

from server_test_env import server_environment
from interaction_client import follow_interaction, interaction_form, resume_interaction


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    NoRedirect())


def request(url, form=None, headers=None):
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    h = dict(headers or {})
    if data is not None:
        h['Content-Type'] = 'application/x-www-form-urlencoded'
    req = urllib.request.Request(url, data=data, headers=h)
    try:
        response = OPENER.open(req, timeout=30)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, response.read().decode(), response.headers


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def binary(root):
    directory = root / '_build/native/debug/build/cmd/server'
    for name in ('server.exe', 'server'):
        if (directory / name).is_file():
            return directory / name
    raise SystemExit('Run moon build --target native first')


def wait_health(base, process, log, deadline=120):
    started = time.monotonic()
    while True:
        if process.poll() is not None:
            log.seek(0)
            raise RuntimeError(log.read().decode(errors='replace'))
        try:
            if request(base + '/health')[0] == 200:
                return
        except OSError:
            pass
        if time.monotonic() - started > deadline:
            raise TimeoutError('server did not start')
        time.sleep(0.2)


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def main():
    root = Path(__file__).resolve().parents[1]
    port = free_port()
    base = f'http://127.0.0.1:{port}'
    redirect_uri = 'http://127.0.0.1:8080/callback'
    data_dir = root / '_build/interop' / secrets.token_hex(8)
    data_dir.mkdir(parents=True, exist_ok=True)
    checks = []
    with tempfile.TemporaryFile() as log:
        server = subprocess.Popen([str(binary(root))], cwd=root,
            env=server_environment(root, MOON_OIDC_PORT=str(port),
                     MOON_OIDC_DATA=str(data_dir)),
            stdout=log, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        try:
            wait_health(base, server, log)
            session = OAuth2Session('demo-web', redirect_uri=redirect_uri,
                scope='openid profile email offline_access')
            # RFC 7636 parameters are passed explicitly so the check does not
            # depend on how the library generates PKCE material internally.
            verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode()
            challenge = base64.urlsafe_b64encode(
                hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
            state = secrets.token_urlsafe(16)
            authorize_url, _ = session.create_authorization_url(
                base + '/auth', state=state, code_challenge=challenge,
                code_challenge_method='S256', prompt='consent')
            status, page, headers = follow_interaction(
                base, request(authorize_url), lambda url: request(url))
            assert "name='password'" in page, (status, page[:200])
            checks.append('Authlib authorization request accepted by /auth')
            action, prompt = interaction_form(page)
            status, _, headers = request(base + action, dict(
                prompt=prompt, username='alice',
                password='demo-password', consent='yes'), {'Origin': base})
            status, _, headers = resume_interaction(base, (status, '', headers), request)
            assert status == 303, (status, headers)
            callback = headers['Location']
            assert callback.startswith(redirect_uri), callback
            # Authlib parses the code from the authorization response and adds
            # the PKCE verifier it kept from the authorization request.
            token = session.fetch_token(base + '/token',
                authorization_response=callback, code_verifier=verifier)
            assert token.get('access_token') and token.get('id_token'), token
            assert token.get('refresh_token'), 'offline_access grant did not yield a refresh token'
            checks.append('Authlib exchanged the code with PKCE')
            jwks = json.loads(request(base + '/jwks')[1])
            key_set = JsonWebKey.import_key_set(jwks)
            jwt = JsonWebToken(['RS256'])
            claims = jwt.decode(token['id_token'], key_set)
            claims.validate()
            assert claims['iss'] == base, claims
            assert claims['aud'] == 'demo-web', claims
            assert claims['sub'] == 'demo-user', claims
            checks.append('Authlib verified the RS256 ID Token against JWKS')
            status, body, _ = request(base + '/me', headers={
                'Authorization': 'Bearer ' + token['access_token']})
            assert status == 200, (status, body)
            info = json.loads(body)
            assert info['sub'] == 'demo-user', info
            assert info['email'] == 'alice@example.test', info
            checks.append('Authlib token accessed UserInfo')
            refreshed = session.refresh_token(base + '/token')
            assert refreshed.get('access_token'), refreshed
            assert refreshed.get('refresh_token') != token.get('refresh_token')
            checks.append('Authlib refreshed and rotated the token')
            status, _, _ = request(base + '/token/revocation', dict(
                token=refreshed['access_token'],
                token_type_hint='access_token', client_id='demo-web'))
            assert status == 200, status
            status, _, _ = request(base + '/me', headers={
                'Authorization': 'Bearer ' + refreshed['access_token']})
            assert status == 401, status
            checks.append('Authlib revocation removed access')
        finally:
            stop(server)
    for check in checks:
        print('  PASS', check)
    print(f'PASS: Authlib OIDC client interop ({len(checks)} checks)')


if __name__ == '__main__':
    main()
