"""Check documented opaque-token, introspection and device flows over real HTTP."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.parse

from server_test_env import server_environment
from client_demo import Client, verify_id_token
from restart_check import binary_path, free_port, stop, wait_healthy


DEVICE = 'urn:ietf:params:oauth:grant-type:device_code'


def json_request(client, path, form):
    status, body, _ = client.request(path, form)
    return status, json.loads(body)


def main():
    if not __debug__:
        raise SystemExit('Python assertions must be enabled for this check.')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    checks = []
    with tempfile.TemporaryDirectory(prefix='moon-readme-http-') as tmp:
        directory = Path(tmp)
        config = json.loads((root / 'config/demo.json').read_text(encoding='utf-8'))
        config.pop('formats', None)  # Exercise the actual library default.
        config['routes'] = dict(code_verification='/verify-device', device_authorization='/device/start')
        config['clients'].append(dict(client_id='device-review', token_endpoint_auth_method='none',
            redirect_uris=['http://127.0.0.1:8083/callback'], scopes=['openid', 'profile'],
            grant_types=['authorization_code', DEVICE], response_types=['code']))
        path = directory / 'config.json'
        path.write_text(json.dumps(config), encoding='utf-8')
        port = free_port()
        base = f'http://127.0.0.1:{port}'
        with tempfile.TemporaryFile() as log:
            server = subprocess.Popen([str(binary_path(root))], cwd=root,
                env=server_environment(root, MOON_OIDC_CONFIG=path,
                    MOON_OIDC_DATA=directory / 'data', MOON_OIDC_PORT=port),
                stdout=log, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            try:
                wait_healthy(base, server, log)
                client = Client(base)
                jwks = json.loads(client.request('/jwks')[1])
                params, verifier, interaction = client.start(scope='openid profile email offline_access', prompt='consent')
                status, _, headers = client.login(interaction)
                assert status == 303
                code = urllib.parse.parse_qs(urllib.parse.urlsplit(headers['Location']).query)['code'][0]
                status, tokens = client.exchange(code, verifier)
                assert status == 200, tokens
                access = tokens['access_token']
                assert '.' not in access, 'default Access Token must be opaque'
                verify_id_token(tokens['id_token'], jwks, base, params['nonce'])
                checks.append('default opaque access token and independently verified ID Token')
                assert client.request('/me', headers={'Authorization': 'Bearer ' + access})[0] == 200
                status, active = json_request(client, '/token/introspection', dict(token=access, client_id='demo-web'))
                assert status == 200 and active['active'] is True and active['sub'] == 'demo-user', active
                checks.append('opaque UserInfo and active introspection')
                status, other = json_request(client, '/token/introspection', dict(token=access, client_id='demo-app'))
                assert status == 200 and other['active'] is False, other
                checks.append('another client cannot introspect the token')
                status, refreshed = json_request(client, '/token', dict(grant_type='refresh_token',
                    refresh_token=tokens['refresh_token'], client_id='demo-web'))
                assert status == 200 and refreshed['refresh_token'] != tokens['refresh_token'], refreshed
                assert '.' not in refreshed['access_token']
                checks.append('opaque access token refresh and rotation')
                status, _, _ = client.request('/token/revocation', dict(token=refreshed['access_token'], client_id='demo-web'))
                assert status == 200
                status, inactive = json_request(client, '/token/introspection', dict(token=refreshed['access_token'], client_id='demo-web'))
                assert status == 200 and inactive['active'] is False, inactive
                assert client.request('/me', headers={'Authorization': 'Bearer ' + refreshed['access_token']})[0] == 401
                checks.append('revoked opaque token is inactive and cannot access UserInfo')

                status, discovery_body, _ = client.request('/.well-known/openid-configuration')
                assert status == 200 and json.loads(discovery_body)['device_authorization_endpoint'] == base + '/device/start'
                device = Client(base)
                status, started = json_request(device, '/device/start', dict(client_id='device-review', scope='openid profile'))
                assert status == 200, started
                assert started['verification_uri'] == base + '/verify-device', started
                complete = urllib.parse.urlsplit(started['verification_uri_complete'])
                assert complete.path == '/verify-device'
                assert urllib.parse.parse_qs(complete.query)['user_code'] == [started['user_code']]
                checks.append('configured device routes appear in discovery and both verification links')
                status, page, _ = device.request(complete.path + '?' + complete.query)
                assert status == 200 and "name='password'" in page
                poll = dict(grant_type=DEVICE, client_id='device-review', device_code=started['device_code'])
                status, pending = json_request(device, '/token', poll)
                assert status == 400 and pending['error'] == 'authorization_pending', pending
                checks.append('device code remains pending before user approval')
                status, page, _ = device.request('/verify-device', dict(user_code=started['user_code'],
                    username='alice', password='wrong', consent='yes'), {'Origin': base})
                assert status == 200 and '用户名或密码错误' in page
                status, page, _ = device.request('/verify-device', dict(user_code=started['user_code'],
                    username='alice', password='demo-password', consent='yes'), {'Origin': base})
                assert status == 200 and '设备已授权' in page
                time.sleep(6)  # The documented default device poll interval is 5s.
                status, granted = json_request(device, '/token', poll)
                assert status == 200, granted
                verify_id_token(granted['id_token'], jwks, base, None, client_id='device-review')
                assert device.request('/me', headers={'Authorization': 'Bearer ' + granted['access_token']})[0] == 200
                checks.append('device login rejects wrong credentials then issues usable verified tokens')
                status, consumed = json_request(device, '/token', poll)
                assert status == 400, consumed
                checks.append('consumed device code cannot issue tokens twice')
            finally:
                stop(server)

        # A normal automatic demo must ignore a developer's existing issuer,
        # config and data directory, and must not mutate that data directory.
        protected = directory / 'existing-user-data'
        protected.mkdir()
        (protected / 'state.json').write_text('leave this existing data untouched', encoding='utf-8')
        before = {p.name: p.read_bytes() for p in protected.iterdir()}
        env = dict(os.environ, MOON_OIDC_DATA=str(protected), MOON_OIDC_CONFIG=str(directory / 'missing.json'),
                   MOON_OIDC_ISSUER='https://existing.example.test', MOON_OIDC_DEMO_PASSWORD='wrong')
        demo = subprocess.run([sys.executable, 'scripts/client_demo.py', '--report', str(directory / 'demo.json')],
            cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding='utf-8', errors='replace')
        assert demo.returncode == 0, demo.stdout
        assert before == {p.name: p.read_bytes() for p in protected.iterdir()}
        assert len(json.loads((directory / 'demo.json').read_text(encoding='utf-8'))['checks']) == 28
        checks.append('automatic demo ignores manual environment settings and preserves existing user data')
    report = dict(passed=True, checks=checks, count=len(checks))
    if args.report:
        out = Path(args.report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    for check in checks:
        print('PASS ' + check)
    print('PASS README HTTP checks:', len(checks))


if __name__ == '__main__':
    main()
