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

from client_demo import Client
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
        client_notification_endpoint=f'http://127.0.0.1:{receiver.server_port}/ping')
    config['clients'] = [client_config]
    config['ciba_delivery_modes'] = ['poll', 'ping']
    with tempfile.TemporaryDirectory(prefix='moon-ciba-') as directory:
        directory = Path(directory)
        path = directory / 'config.json'
        path.write_text(json.dumps(config), encoding='utf8')
        port = free_port()
        base = f'http://127.0.0.1:{port}'
        with open(directory / 'server.log', 'w+b') as log:
            proc = subprocess.Popen([str(binary_path(root))], cwd=root,
                env=dict(os.environ, MOON_OIDC_CONFIG=str(path), MOON_OIDC_DATA=str(directory / 'data'), MOON_OIDC_PORT=str(port)),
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
                print('PASS CIBA hint → bound device form → authenticated approval → real ping → token → UserInfo')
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
                    env=dict(os.environ, MOON_OIDC_CONFIG=str(path), MOON_OIDC_DATA=str(directory / 'data'), MOON_OIDC_PORT=str(port)),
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
            finally:
                stop(proc)
                receiver.shutdown()
                receiver.server_close()


if __name__ == '__main__':
    main()
