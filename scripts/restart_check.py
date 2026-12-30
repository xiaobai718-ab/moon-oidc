"""Verify that a restart keeps the signing identity, live credentials and code consumption.

Starts the built server twice against the same data directory and checks that
the JWKS kid is unchanged, an already issued access token still works, a
consumed authorization code stays consumed, and new tokens can still be issued.
"""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.parse

from server_test_env import server_environment
from client_demo import Client


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def binary_path(root):
    directory = root / '_build/native/debug/build/cmd/server'
    for name in ('server.exe', 'server'):
        if (directory / name).is_file():
            return directory / name
    raise SystemExit('Run moon build --target native first')


def wait_healthy(base, process, log, deadline=120):
    started = time.monotonic()
    while True:
        if process.poll() is not None:
            log.seek(0)
            raise RuntimeError(log.read().decode(errors='replace'))
        try:
            if Client(base).request('/health')[0] == 200:
                return
        except OSError:
            pass
        if time.monotonic() - started > deadline:
            raise TimeoutError('server did not start')
        time.sleep(0.2)


def start(binary, root, port, data_dir, log):
    process = subprocess.Popen([str(binary)], cwd=root,
        env=server_environment(root, MOON_OIDC_PORT=str(port), MOON_OIDC_DATA=str(data_dir)),
        stdout=log, stderr=subprocess.STDOUT,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
    wait_healthy(f'http://127.0.0.1:{port}', process, log)
    return process


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def obtain(base):
    """Run one login flow and return its live access token, code and verifier."""
    client = Client(base)
    _, verifier, interaction = client.start()
    status, _, headers = client.login(interaction)
    assert status == 303, status
    code = urllib.parse.parse_qs(urllib.parse.urlparse(headers['Location']).query)['code'][0]
    status, tokens = client.exchange(code, verifier)
    assert status == 200, tokens
    return client, code, verifier, tokens['access_token']


def main():
    root = Path(__file__).resolve().parents[1]
    binary = binary_path(root)
    port = free_port()
    base = f'http://127.0.0.1:{port}'
    data_dir = root / '_build/restart-check' / secrets.token_hex(8)
    data_dir.mkdir(parents=True, exist_ok=True)
    checks = []
    with tempfile.TemporaryFile() as log:
        process = start(binary, root, port, data_dir, log)
        try:
            client, code, verifier, access = obtain(base)
            jwks = json.loads(client.request('/jwks')[1])
            kid_before = jwks['keys'][0]['kid']
        finally:
            stop(process)
        process = start(binary, root, port, data_dir, log)
        try:
            after = Client(base)
            kid_after = json.loads(after.request('/jwks')[1])['keys'][0]['kid']
            assert kid_after == kid_before, (kid_before, kid_after)
            checks.append('signing key identity survives restart')
            status, body, _ = after.request('/me',
                headers={'Authorization': 'Bearer ' + access})
            assert status == 200, (status, body)
            checks.append('access token issued before restart still works')
            assert after.exchange(code, verifier)[0] == 400, 'consumed code came back'
            checks.append('consumed authorization code stays consumed')
            _, _, _, new_access = obtain(base)
            assert after.request('/me',
                headers={'Authorization': 'Bearer ' + new_access})[0] == 200
            checks.append('new tokens can still be issued after restart')
        finally:
            stop(process)
    for check in checks:
        print('  PASS', check)
    print(f'PASS: restart continuity ({len(checks)} checks)')


if __name__ == '__main__':
    main()
