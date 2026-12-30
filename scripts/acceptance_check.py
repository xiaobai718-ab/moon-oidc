"""Run the repository's acceptance checks locally or in CI; never publish.

The JSON report records the actual checkout, toolchain, commands and exit codes.
Run with the Python environment containing requirements-interop.txt for --group all.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]


def capture(command):
    try:
        result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, encoding='utf-8',
                                errors='replace', check=False)
    except OSError as error:
        return 127, str(error)
    return result.returncode, result.stdout.strip()


def main():
    # The parent process also writes child logs; Windows redirected stdout may
    # otherwise use a legacy code page even when the children use UTF-8.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='replace')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--group', choices=['core', 'interop', 'all'], default='all')
    parser.add_argument('--output', default='_build/acceptance')
    args = parser.parse_args()
    output = (ROOT / args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    env = {key: value for key, value in os.environ.items()
           if not key.startswith('MOON_OIDC_')}
    env.update(PYTHONUTF8='1', PYTHONIOENCODING='utf-8', PYTHONUNBUFFERED='1')
    moon = 'moon.exe' if os.name == 'nt' else 'moon'
    compiler = 'moonc.exe' if os.name == 'nt' else 'moonc'
    _, commit = capture(['git', 'rev-parse', 'HEAD'])
    _, changes = capture(['git', 'status', '--porcelain'])
    _, moon_version = capture([moon, 'version', '--all'])
    compiler_code, compiler_version = capture([compiler, '-v'])
    node_code, node_version = capture(['node', '--version'])
    report = dict(schema='moonoidc.acceptance/1', group=args.group,
                  started_at=datetime.now(timezone.utc).isoformat(),
                  commit=commit, dirty=bool(changes), working_tree=changes.splitlines(),
                  moon=moon_version, moonc=compiler_version,
                  python=sys.version, node=node_version if node_code == 0 else None,
                  steps=[], passed=False)
    path = output / (args.group + '.json')

    def save():
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    if not __debug__:
        report['error'] = 'Python assertions are disabled; remove -O / PYTHONOPTIMIZE before verification.'
        save()
        print(report['error'], file=sys.stderr)
        return 1
    if args.group != 'core' and node_code != 0:
        report['error'] = 'Node.js is required for the interop group: ' + node_version
        save()
        print(report['error'], file=sys.stderr)
        return 1

    match = re.search(r'(?<![\d.])(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?', compiler_version)
    acceptable = False
    if compiler_code == 0 and match:
        base = tuple(int(match[i]) for i in (1, 2, 3))
        acceptable = base > (1, 0, 0) or (base == (1, 0, 0) and
                       (match[4] is None or int(match[4]) >= 3))
    if not acceptable:
        report['error'] = 'Acceptance requires moonc >= 1.0.0-rc3: ' + compiler_version
        save()
        print(report['error'], file=sys.stderr)
        return 1

    core = [
        ('format', [moon, 'fmt', '--check']),
        ('native-check', [moon, 'check', '--target', 'native', '--deny-warn']),
        ('native-tests', [moon, 'test', '--target', 'native', '--deny-warn']),
        ('native-build', [moon, 'build', '--target', 'native', '--deny-warn']),
        ('library-example', [moon, 'run', 'examples/basic', '--target', 'native']),
        ('demo-config', [moon, 'run', 'cmd/admin', '--target', 'native', '--', 'check-config', 'config/demo.json']),
        ('client-demo', [sys.executable, 'scripts/client_demo.py', '--report', str(output / 'mvp-example.json')]),
        ('readme-http', [sys.executable, 'scripts/readme_http_check.py', '--report', str(output / 'readme-http.json')]),
        ('restart', [sys.executable, 'scripts/restart_check.py']),
        ('cookies', [sys.executable, 'scripts/cookie_check.py']),
        ('relying-parties', [sys.executable, 'scripts/rp_flow_check.py']),
    ]
    interop = [('jose', ['node', 'scripts/jose_check.mjs'])] + [
        (name, [sys.executable, 'scripts/' + script]) for name, script in [
            ('signing', 'signing_http_check.py'),
            ('encryption', 'encryption_http_check.py'),
            ('mtls', 'mtls_check.py'),
            ('ciba', 'ciba_check.py'),
            ('metadata', 'metadata_choices_check.py'),
            ('request-encryption', 'request_encryption_check.py'),
            ('authlib', 'interop_authlib.py'),
        ]
    ]
    steps = (core if args.group != 'interop' else []) + (interop if args.group != 'core' else [])
    save()
    for name, command in steps:
        print('RUN ' + name + ': ' + ' '.join(command), flush=True)
        started = time.monotonic()
        log_path = output / (name + '.log')
        with log_path.open('w', encoding='utf-8') as log:
            try:
                result = subprocess.run(command, cwd=ROOT, env=env, stdout=log,
                                        stderr=subprocess.STDOUT, check=False)
                code = result.returncode
            except OSError as error:
                log.write(str(error) + '\n')
                code = 127
        log_text = log_path.read_text(encoding='utf-8', errors='replace')
        print(log_text[-8000:], end='' if log_text.endswith('\n') else '\n', flush=True)
        entry = dict(name=name, command=command, exit_code=code,
                     seconds=round(time.monotonic() - started, 2), log=str(log_path.relative_to(output)))
        if name == 'native-tests':
            totals = re.search(r'Total tests:\s*(\d+),\s*passed:\s*(\d+),\s*failed:\s*(\d+)', log_text)
            if totals:
                entry['tests'] = dict(zip(('total', 'passed', 'failed'), map(int, totals.groups())))
        report['steps'].append(entry)
        save()
        if code != 0:
            print('FAIL ' + name + '; report: ' + str(path), file=sys.stderr)
            return code
        print('PASS ' + name, flush=True)
    report['passed'] = True
    report['finished_at'] = datetime.now(timezone.utc).isoformat()
    save()
    print('PASS acceptance ' + args.group + '; report: ' + str(path))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
