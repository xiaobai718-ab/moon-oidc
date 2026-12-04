"""Run the built native server on loopback and exercise its public HTTP surface."""

import copy
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def main():
    root = Path(__file__).resolve().parents[1]
    suffix = ".exe" if os.name == "nt" else ""
    binary = root / "_build/native/debug/build/cmd/server" / ("server" + suffix)
    if not binary.is_file():
        raise SystemExit("Run moon build --target native first")

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    base = f"http://127.0.0.1:{port}"
    environment = dict(os.environ, MOON_OIDC_PORT=str(port), MOON_OIDC_ISSUER=base)
    # Ignore machine proxy settings: every smoke request must stay on loopback.
    http = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(path, body=None, raw=None, headers=None):
        data = raw if raw is not None else (
            json.dumps(body).encode() if body is not None else None
        )
        req = urllib.request.Request(base + path, data=data, headers={
            "Content-Type": "application/json", **(headers or {})
        })
        try:
            response = http.open(req, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            assert response.headers.get("Cache-Control") == "no-store"
            return response.status, json.load(response), response.headers

    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(
            [str(binary)], cwd=root, env=environment, stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        try:
            deadline = time.monotonic() + 15
            while True:
                if process.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(log.read().decode(errors="replace"))
                try:
                    status, health, _ = request("/health")
                    break
                except (OSError, urllib.error.URLError):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.1)
            assert status == 200 and health["token_issuance"] is False

            status, preview, _ = request("/dev/discovery", headers={"Host": "evil.example"})
            assert status == 200
            assert preview["status"] == "preview_only"
            assert preview["metadata"]["issuer"] == base

            valid = {
                "client_id": "demo-web",
                "redirect_uri": "http://127.0.0.1:8080/callback",
                "response_type": "code",
                "scope": "openid profile",
                "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                "code_challenge_method": "S256",
            }
            status, result, _ = request("/dev/validate-authorization", valid)
            assert status == 200 and result["valid"] and not result["code_issued"]

            for field, value, code in [
                ("client_id", "attacker", "invalid_request"),
                ("redirect_uri", "https://evil.example/callback", "invalid_request"),
                ("scope", "openid admin", "invalid_scope"),
                ("code_challenge_method", "plain", "invalid_request"),
                ("response_type", "token", "unsupported_response_type"),
            ]:
                invalid = copy.copy(valid)
                invalid[field] = value
                status, error, headers = request("/dev/validate-authorization", invalid)
                assert status == 400 and error["error"] == code
                assert "Location" not in headers

            status, _, _ = request("/dev/validate-authorization", raw=b"{broken")
            assert status == 400
            status, _, _ = request("/dev/validate-authorization", raw=b" " * 8193)
            assert status == 413

            for path in ["/.well-known/openid-configuration", "/authorize", "/token", "/userinfo", "/jwks"]:
                status, error, _ = request(path)
                assert status == 503 and error["error"] == "temporarily_unavailable"
            status, _, _ = request("/unknown")
            assert status == 404
            print("HTTP smoke passed: health, fixed issuer, validation/rejections, body limit, pending endpoints")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


if __name__ == "__main__":
    main()
