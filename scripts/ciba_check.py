"""Exercise native CIBA device approval, ping delivery, polling and UserInfo."""
import http.server
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from server_test_env import server_environment
from client_demo import Client, b64
from restart_check import binary_path, free_port, stop, wait_healthy


def main():
    notifications = []
    fail_once = set()
    class Receiver(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
                chunks = []
                while True:
                    size = int(self.rfile.readline().split(b';', 1)[0], 16)
                    if not size:
                        assert self.rfile.readline() == b'\r\n'
                        break
                    assert size <= 4096
                    chunks.append(self.rfile.read(size))
                    assert self.rfile.read(2) == b'\r\n'
                raw = b''.join(chunks)
            else:
                raw = self.rfile.read(int(self.headers['Content-Length']))
            document = json.loads(raw)
            notifications.append((self.headers.get('Authorization'), document))
            if document.get('auth_req_id') in fail_once:
                fail_once.remove(document['auth_req_id'])
                self.send_response(503)
                self.end_headers()
                return
            self.send_response(204)
            self.end_headers()
        def log_message(self, *_):
            pass
    receiver = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Receiver)
    thread = threading.Thread(target=receiver.serve_forever, daemon=True)
    thread.start()
    root = Path(__file__).resolve().parents[1]
    config = json.loads((root / 'config/demo.json').read_text(encoding='utf8'))
    client_config = config['clients'][0]
    client_config.update(client_id='ciba-app',
        grant_types=['authorization_code', 'refresh_token', 'urn:openid:params:grant-type:ciba'],
        backchannel_token_delivery_mode='ping', client_notification_endpoint=f'http://127.0.0.1:{receiver.server_port}/ping')
    signing_key = ec.generate_private_key(ec.SECP256R1())
    numbers = signing_key.public_key().public_numbers()
    public_key = dict(kty='EC', crv='P-256', kid='ciba-es256',
        x=b64(numbers.x.to_bytes(32, 'big')), y=b64(numbers.y.to_bytes(32, 'big')))
    signed_config = dict(client_config, client_id='ciba-signed', backchannel_token_delivery_mode='poll',
        backchannel_authentication_request_signing_alg='ES256', jwks={'keys': [public_key]})
    config['clients'] = [client_config, signed_config]
    config['ciba_delivery_modes'] = ['poll', 'ping']
    with tempfile.TemporaryDirectory(prefix='moon-ciba-') as directory:
        directory = Path(directory)
        path = directory / 'config.json'
        path.write_text(json.dumps(config), encoding='utf8')
        port = free_port()
        base = f'http://127.0.0.1:{port}'
        with open(directory / 'server.log', 'w+b') as log:
            proc = subprocess.Popen([str(binary_path(root))], cwd=root,
                env=server_environment(root, MOON_OIDC_CONFIG=str(path), MOON_OIDC_DATA=str(directory / 'data'), MOON_OIDC_PORT=str(port)),
                stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            try:
                wait_healthy(base, proc, log)
                client = Client(base)
                form = dict(client_id='ciba-app', scope='openid profile', login_hint='alice',
                    binding_message='AB-42', client_notification_token='a-client-notification-token-with-entropy')
                status, body, _ = client.request('/backchannel', form)
                assert status == 200, (status, body)
                auth_req_id = json.loads(body)['auth_req_id']
                page_path = '/backchannel/' + auth_req_id
                status, page, _ = client.request(page_path)
                assert status == 200
                csrf = re.search(r"name='csrf' value='([^']+)'", page)[1]
                approval = dict(csrf=csrf, username='alice', password='demo-password', consent='yes')
                assert Client(base).request(page_path, approval, {'Origin': base})[0] == 400
                assert client.request(page_path, approval, {'Origin': 'https://untrusted.example'})[0] == 400
                status, body, _ = client.request(page_path, approval, {'Origin': base})
                assert status == 200, (status, body)
                assert notifications == [('Bearer ' + form['client_notification_token'], {'auth_req_id': auth_req_id})], notifications
                status, body, _ = client.request('/token', dict(client_id='ciba-app',
                    grant_type='urn:openid:params:grant-type:ciba', auth_req_id=auth_req_id))
                tokens = json.loads(body)
                assert status == 200 and tokens.get('id_token'), (status, body)
                assert client.request('/me', headers={'Authorization': 'Bearer ' + tokens['access_token']})[0] == 200
                assert client.request(page_path, approval, {'Origin': base})[0] == 400
                print('PASS CIBA hint -> bound device form -> authenticated approval -> real ping -> token -> UserInfo')
                status, body, _ = client.request('/backchannel', form)
                retry_id = json.loads(body)['auth_req_id']
                retry_path = '/backchannel/' + retry_id
                _, page, _ = client.request(retry_path)
                csrf = re.search(r"name='csrf' value='([^']+)'", page)[1]
                fail_once.add(retry_id)
                status, body, _ = client.request(retry_path, dict(approval, csrf=csrf), {'Origin': base})
                assert status == 400 and json.loads(body)['error'] == 'temporarily_unavailable', (status, body)
                stop(proc)
                proc = subprocess.Popen([str(binary_path(root))], cwd=root,
                    env=server_environment(root, MOON_OIDC_CONFIG=str(path), MOON_OIDC_DATA=str(directory / 'data'), MOON_OIDC_PORT=str(port)),
                    stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
                wait_healthy(base, proc, log)
                deadline = time.monotonic() + 10
                while len([body for _, body in notifications if body.get('auth_req_id') == retry_id]) < 2:
                    assert time.monotonic() < deadline, notifications
                    time.sleep(.1)
                status, body, _ = client.request('/token', dict(client_id='ciba-app',
                    grant_type='urn:openid:params:grant-type:ciba', auth_req_id=retry_id))
                assert status == 200 and json.loads(body).get('access_token'), (status, body)
                print('PASS notification outage survives restart and is retried before the client retrieves tokens')
                status, body, _ = client.request('/backchannel', dict(form, binding_message='contains spaces'))
                assert status == 400 and json.loads(body)['error'] == 'invalid_binding_message'
                status, body, _ = client.request('/backchannel', dict(form, login_hint='unknown-account'))
                assert status == 400 and json.loads(body)['error'] == 'unknown_user_id'
                print('PASS invalid binding message, unknown account, Origin and browser binding are refused')
                def signed_request(claims):
                    protected = b64(json.dumps(dict(alg='ES256', kid='ciba-es256')).encode())
                    payload = b64(json.dumps(claims).encode())
                    message = protected + '.' + payload
                    r, s = decode_dss_signature(signing_key.sign(message.encode(), ec.ECDSA(hashes.SHA256())))
                    return message + '.' + b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))
                timestamp = int(time.time())
                claims = dict(iss='ciba-signed', aud=[base], exp=timestamp+120, iat=timestamp,
                    nbf=timestamp-1, jti='signed-ciba-request', scope='openid profile', login_hint='alice')
                signed_form = dict(client_id='ciba-signed', request=signed_request(claims),
                    login_hint='unknown-outer-account', scope='unknown-outer-scope')
                status, body, _ = client.request('/backchannel', signed_form)
                assert status == 200 and set(json.loads(body)) == {'auth_req_id', 'expires_in'}, (status, body)
                signed_id = json.loads(body)['auth_req_id']
                _, page, _ = client.request('/backchannel/' + signed_id)
                csrf = re.search(r"name='csrf' value='([^']+)'", page)[1]
                assert client.request('/backchannel/' + signed_id, dict(approval, csrf=csrf), {'Origin': base})[0] == 200
                status, body, _ = client.request('/token', dict(client_id='ciba-signed',
                    grant_type='urn:openid:params:grant-type:ciba', auth_req_id=signed_id))
                assert status == 200 and json.loads(body).get('id_token'), (status, body)
                for missing in ['exp', 'iat', 'nbf', 'jti']:
                    changed = dict(claims)
                    del changed[missing]
                    status, body, _ = client.request('/backchannel', dict(signed_form, request=signed_request(changed)))
                    assert status == 400 and json.loads(body)['error'] == 'invalid_request', (missing, status, body)
                for value in [None, 'a.b.c.d.e', signed_request(dict(claims, client_id='other-client'))]:
                    changed = dict(signed_form)
                    if value is None:
                        del changed['request']
                    else:
                        changed['request'] = value
                    status, body, _ = client.request('/backchannel', changed)
                    assert status == 400 and json.loads(body)['error'] == 'invalid_request', (status, body)
                print('PASS ES256 CIBA Request Object -> approval -> tokens; outer parameters ignored; missing claims, missing request, encryption and client mismatch refused')
            finally:
                stop(proc)
                receiver.shutdown()
                receiver.server_close()


if __name__ == '__main__':
    main()
