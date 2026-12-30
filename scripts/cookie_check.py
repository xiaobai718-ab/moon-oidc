"""Real HTTP signed-cookie interoperability, tampering, and rotation checks."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from server_test_env import server_environment
from client_demo import Client
from interaction_client import resume_interaction


def signature(key, value):
    return base64.urlsafe_b64encode(
        hmac.new(key.encode(), ('_session=' + value).encode(), hashlib.sha1).digest()
    ).decode().rstrip('=')


def main():
    root = Path(__file__).resolve().parents[1]
    executable = root / '_build/native/debug/build/cmd/server/server.exe'
    assert executable.exists(), 'moon build --target native first'
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    base = f'http://127.0.0.1:{port}'
    with tempfile.TemporaryDirectory(prefix='moon-oidc-cookies-') as tmp:
        directory = Path(tmp)
        config_path = directory / 'config.json'
        config = json.loads((root / 'config/demo.json').read_text(encoding='utf-8'))
        proc = None
        log = None

        def stop():
            nonlocal proc, log
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                proc = None
            if log is not None:
                log.close()
                log = None

        def start(keys):
            nonlocal proc, log
            config['cookies'] = {'keys': keys}
            config_path.write_text(json.dumps(config), encoding='utf-8')
            log = open(directory / ('server-' + keys[0] + '.log'), 'wb')
            proc = subprocess.Popen([str(executable)], cwd=root,
                env=server_environment(root, MOON_OIDC_CONFIG=str(config_path),
                    MOON_OIDC_DATA=str(directory / 'data'), MOON_OIDC_PORT=str(port),
                    MOON_OIDC_ISSUER=base), stdout=log, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            deadline = time.monotonic() + 90
            while True:
                if proc.poll() is not None:
                    raise RuntimeError('server exited; see ' + str(directory))
                try:
                    if Client(base).request('/health')[0] == 200:
                        return
                except (OSError, urllib.error.URLError):
                    pass
                if time.monotonic() > deadline:
                    raise TimeoutError('server readiness')
                time.sleep(.2)

        try:
            start(['old-key'])
            client = Client(base)
            params, _, interaction = client.start()
            initial_jar = next(h.cookiejar for h in client.opener.handlers
                if isinstance(h, urllib.request.HTTPCookieProcessor))
            paths = {c.name: c.path for c in initial_jar}
            assert paths['_interaction'] == '/interaction/' + interaction
            assert paths['_interaction_resume'] == '/auth/' + interaction
            status, _, headers = client.login(interaction)
            assert status == 303 and 'code=' in headers['Location']
            jar = next(h.cookiejar for h in client.opener.handlers
                       if isinstance(h, urllib.request.HTTPCookieProcessor))
            cookies = {c.name: c.value for c in jar}
            sid = cookies['_session']
            old_sig = cookies['_session.sig']
            assert old_sig == signature('old-key', sid)
            print('PASS signed session cookie matches independent HMAC-SHA1 verifier')
            # Stored session must be flushed before stopping the process.
            stop()
            start(['new-key', 'old-key'])
            params['prompt'] = 'none'
            query = '/auth?' + urllib.parse.urlencode(params)
            status, _, headers = client.request(query)
            assert status == 303 and 'code=' in headers['Location'], headers
            cookies = {c.name: c.value for c in jar}
            assert cookies['_session'] == sid
            assert cookies['_session.sig'] == signature('new-key', sid)
            print('PASS old signature is accepted and re-signed with the new key after restart')
            missing = Client(base).request(query, headers={'Cookie': '_session=' + sid})
            assert missing[0] == 303 and 'error=login_required' in missing[2]['Location']
            print('PASS unsigned session cannot reuse the authenticated session')
            tampered = Client(base).request(query, headers={
                'Cookie': '_session=tampered; _session.sig=' + cookies['_session.sig']})
            assert tampered[0] == 303 and 'error=login_required' in tampered[2]['Location']
            assert any('_session.sig=' in c and 'Max-Age=0' in c
                       for c in tampered[2].get_all('Set-Cookie', []))
            print('PASS tampered cookie is refused and its signature is cleared')
            transient = Client(base)
            _, _, interaction = transient.start()
            status, _, headers = resume_interaction(base, transient.request('/interaction/' + interaction,
                {'username': 'alice', 'password': 'demo-password', 'consent': 'yes', 'remember': 'false'},
                {'Origin': base}), lambda url: transient.request(urllib.parse.urlsplit(url).path))
            assert status == 303 and 'code=' in headers['Location']
            session_headers = [c for c in headers.get_all('Set-Cookie', [])
                               if c.startswith(('_session=', '_session.sig='))]
            assert len(session_headers) == 2 and all('Max-Age' not in c and 'Expires' not in c
                                                   for c in session_headers), session_headers
            assert transient.request(query)[0] == 303
            print('PASS remember=false issues signed browser-session cookies and retains SSO')
            restarting = Client(base)
            _, _, pending = restarting.start()
            submitted = restarting.request('/interaction/' + pending,
                {'username': 'alice', 'password': 'demo-password', 'consent': 'yes'}, {'Origin': base})
            assert submitted[0] == 303 and submitted[2]['Location'] == base + '/auth/' + pending
            assert Client(base).request('/auth/' + pending)[0] == 400
            stop()
            start(['new-key', 'old-key'])
            resumed = restarting.request('/auth/' + pending)
            assert resumed[0] == 303 and 'code=' in resumed[2]['Location'], resumed
            assert restarting.request('/auth/' + pending)[0] == 400
            print('PASS scoped cookies bind the resume route and pending login survives restart exactly once')
            print('PASS: signed cookie HTTP checks (6 checks)')
        finally:
            stop()


if __name__ == '__main__':
    main()
