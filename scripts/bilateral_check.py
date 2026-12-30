"""Run the existing neutral HTTP driver against both native and fixed upstream hosts."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from server_test_env import server_environment
from client_demo import Client
from restart_check import binary_path, free_port, stop, wait_healthy


def main():
    root = Path(__file__).resolve().parents[1]
    output = root / '_build/final-bilateral'
    output.mkdir(parents=True, exist_ok=True)
    driver = 'tests/differential/upstream/drive.mjs'
    subprocess.run(['node', driver, '--self-test'], cwd=root, check=True)
    with tempfile.TemporaryDirectory(prefix='moon-bilateral-') as temporary:
        native_port, upstream_port = free_port(), free_port()
        native_base, upstream_base = f'http://127.0.0.1:{native_port}', f'http://127.0.0.1:{upstream_port}'
        processes = []
        with open(output / 'native.log', 'w+b') as native_log, open(output / 'upstream.log', 'w+b') as upstream_log:
            try:
                native = subprocess.Popen([str(binary_path(root))], cwd=root,
                    env=server_environment(root, MOON_OIDC_PORT=str(native_port), MOON_OIDC_ISSUER=native_base,
                        MOON_OIDC_CONFIG=str(root / 'tests/differential/upstream/moonoidc.json'), MOON_OIDC_DATA=temporary),
                    stdout=native_log, stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
                processes.append(native)
                upstream = subprocess.Popen(['node', 'tests/differential/upstream/server.mjs'], cwd=root,
                    env=dict(os.environ, DIFF_PORT=str(upstream_port), DIFF_ISSUER=upstream_base),
                    stdout=upstream_log, stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
                processes.append(upstream)
                wait_healthy(native_base, native, native_log)
                deadline = time.monotonic() + 60
                while True:
                    if upstream.poll() is not None:
                        upstream_log.seek(0)
                        raise RuntimeError(upstream_log.read().decode(errors='replace'))
                    try:
                        if Client(upstream_base).request('/.well-known/openid-configuration')[0] == 200:
                            break
                    except OSError:
                        pass
                    assert time.monotonic() < deadline, 'Upstream did not start'
                    time.sleep(.2)
                for name, base in [('upstream', upstream_base), ('native', native_base)]:
                    subprocess.run(['node', driver, '--base', base, '--out', str(output / (name + '.json'))], cwd=root, check=True)
                result = subprocess.run(['node', driver, '--compare', str(output / 'upstream.json'),
                    str(output / 'native.json'), '--out', str(output / 'compare.json')], cwd=root)
                report = json.loads((output / 'compare.json').read_text(encoding='utf8'))
                assert report['total'] > 0, 'No observations compared'
                print(f"Compared {report['agreeing']}/{report['total']} observations; report: _build/final-bilateral/compare.json")
                return result.returncode
            finally:
                for process in processes:
                    stop(process)


if __name__ == '__main__':
    raise SystemExit(main())
