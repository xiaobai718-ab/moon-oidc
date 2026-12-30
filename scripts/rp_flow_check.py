"""Drive two demo relying parties through the full browser flow.

Starts the provider plus two instances of cmd/demo-rp (demo-web on 8080,
demo-app on 8081) and follows real redirects: login, consent reuse through the
browser session, callback exchange, UserInfo page and RP-initiated logout.
"""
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
import http.cookiejar

from server_test_env import server_environment
from interaction_client import follow_interaction, interaction_form, resume_interaction


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Browser:
    """One cookie jar shared across ports, like a single browser."""

    def __init__(self):
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            NoRedirect())

    def get(self, url):
        return self._send(url, None)

    def post(self, url, form, origin=None):
        data = urllib.parse.urlencode(form).encode()
        headers = {'Content-Type': 'application/x-www-form-urlencoded'}
        if origin:
            headers['Origin'] = origin
        response = self._send(url, data, headers)
        parsed = urllib.parse.urlsplit(url)
        base = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, '', '', ''))
        return resume_interaction(base, response, self.get)

    def _send(self, url, data, headers=None):
        request = urllib.request.Request(url, data=data, headers=headers or {})
        try:
            response = self.opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, response.read().decode(), response.headers


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def binary(root, package, name):
    directory = root / '_build/native/debug/build' / package
    for candidate in (name + '.exe', name):
        if (directory / candidate).is_file():
            return directory / candidate
    raise SystemExit('Run moon build --target native first')


def wait_health(base, process, log, deadline=90):
    started = time.monotonic()
    while True:
        if process.poll() is not None:
            log.seek(0)
            raise RuntimeError(log.read().decode(errors='replace'))
        try:
            if Browser().get(base + '/health')[0] == 200:
                return
        except OSError:
            pass
        if time.monotonic() - started > deadline:
            raise TimeoutError('server did not start')
        time.sleep(0.2)


def wait_listening(base, process, log, deadline=60):
    started = time.monotonic()
    while True:
        if process.poll() is not None:
            log.seek(0)
            raise RuntimeError(log.read().decode(errors='replace'))
        try:
            if Browser().get(base + '/')[0] in (200, 302):
                return
        except OSError:
            pass
        if time.monotonic() - started > deadline:
            raise TimeoutError('relying party did not start')
        time.sleep(0.2)


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def interaction_page(browser, authorize, provider):
    return follow_interaction(provider, browser.get(authorize), browser.get)


def follow_to_callback(browser, start_url, provider):
    """Walk an RP start URL through the provider and back to the RP callback."""
    status, _, headers = browser.get(start_url)
    assert status == 302, (start_url, status)
    authorize_url = headers['Location']
    assert authorize_url.startswith(provider + '/auth?'), authorize_url
    return authorize_url


def main():
    root = Path(__file__).resolve().parents[1]
    provider_bin = binary(root, 'cmd/server', 'server')
    rp_bin = binary(root, 'cmd/demo-rp', 'demo-rp')
    provider_port = free_port()
    provider = f'http://127.0.0.1:{provider_port}'
    data_dir = root / '_build/rp-flow' / secrets.token_hex(8)
    data_dir.mkdir(parents=True, exist_ok=True)
    checks = []
    with tempfile.TemporaryFile() as log, tempfile.TemporaryFile() as rp_log:
        server = subprocess.Popen([str(provider_bin)], cwd=root,
            env=server_environment(root, MOON_OIDC_PORT=str(provider_port),
                     MOON_OIDC_DATA=str(data_dir)),
            stdout=log, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        web = app = None
        try:
            wait_health(provider, server, log)
            web = subprocess.Popen([str(rp_bin)], cwd=root,
                env=dict(os.environ, MOON_RP_PORT='8080', MOON_RP_CLIENT='demo-web',
                         MOON_RP_REDIRECT='http://127.0.0.1:8080/callback',
                         MOON_RP_SCOPES='openid profile email',
                         MOON_OIDC_PROVIDER=provider),
                stdout=rp_log, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            app = subprocess.Popen([str(rp_bin)], cwd=root,
                env=dict(os.environ, MOON_RP_PORT='8081', MOON_RP_CLIENT='demo-app',
                         MOON_RP_REDIRECT='http://127.0.0.1:8081/callback',
                         MOON_RP_SCOPES='openid profile',
                         MOON_OIDC_PROVIDER=provider),
                stdout=rp_log, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            wait_listening('http://127.0.0.1:8080', web, rp_log)
            wait_listening('http://127.0.0.1:8081', app, rp_log)
            browser = Browser()
            # First app: password login, callback, identity page.
            authorize = follow_to_callback(browser, 'http://127.0.0.1:8080/', provider)
            status, page, _ = interaction_page(browser, authorize, provider)
            assert status == 200 and "name='password'" in page, status
            action, prompt = interaction_form(page)
            status, _, headers = browser.post(provider + action, dict(
                prompt=prompt, username='alice', password='demo-password', consent='yes'),
                origin=provider)
            assert status == 303, (status, headers)
            callback = headers['Location']
            assert callback.startswith('http://127.0.0.1:8080/callback?'), callback
            status, page, _ = browser.get(callback)
            assert status == 200 and '登录成功' in page, (status, page[:200])
            assert 'demo-user' in page and 'alice@example.test' in page, page[:400]
            checks.append('demo-web callback shows the signed in identity')
            # Second app on the same browser: consent only, no password.
            authorize = follow_to_callback(browser, 'http://127.0.0.1:8081/', provider)
            status, page, _ = interaction_page(browser, authorize, provider)
            assert status == 200 and "name='password'" not in page, (status, page[:300])
            assert "value='consent'" in page, page[:300]
            action, prompt = interaction_form(page)
            assert prompt == 'consent', prompt
            status, _, headers = browser.post(provider + action,
                dict(prompt=prompt, consent='yes'), origin=provider)
            assert status == 303, (status, headers)
            status, page, _ = browser.get(headers['Location'])
            assert status == 200 and '登录成功' in page, (status, page[:200])
            # demo-app was only granted openid profile.
            assert 'name' in page and 'email' not in page, page[:400]
            checks.append('second app reuses the session and its own scope')
            # Logout from the first app: the provider renders the upstream
            # confirmation form, and submitting it ends the browser session.
            status, _, headers = browser.get('http://127.0.0.1:8080/logout')
            assert status == 302 and '/session/end' in headers['Location'], (status, headers)
            status, page, _ = browser.get(headers['Location'])
            assert status == 200 and "name='xsrf'" in page, (status, page[:300])
            xsrf = re.search("name='xsrf' value='([^']+)'", page).group(1)
            status, _, headers = browser.post(
                provider + '/session/end/confirm',
                dict(xsrf=xsrf, logout='yes'))
            assert status == 303 and headers['Location'].startswith(
                'http://127.0.0.1:8080/after-logout'), (status, headers)
            status, page, _ = browser.get(headers['Location'])
            assert status == 200 and '已退出' in page, status
            checks.append('RP-initiated logout returns to the registered page')
            # After logout the next request asks for a password again.
            authorize = follow_to_callback(browser, 'http://127.0.0.1:8080/', provider)
            status, page, _ = interaction_page(browser, authorize, provider)
            assert status == 200 and "name='password'" in page, status
            checks.append('logout forces a new login')
        finally:
            for process in (app, web, server):
                if process:
                    stop(process)
    for check in checks:
        print('  PASS', check)
    print(f'PASS: demo relying party flow ({len(checks)} checks)')


if __name__ == '__main__':
    main()
