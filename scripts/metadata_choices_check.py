"""Real registration/update/restart and PKCE flows with RP metadata choices."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from server_test_env import server_environment
from client_demo import Client, b64
from interaction_client import interaction_id
from restart_check import binary_path, free_port, stop, wait_healthy
from signing_http_check import verified


def request_json(base, path, document=None, token=None, method=None):
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    request = urllib.request.Request(base + path,
        data=json.dumps(document).encode() if document is not None else None,
        headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        response = opener.open(request, timeout=30)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


def assertion(secret, client_id, base):
    timestamp = int(time.time())
    claims = dict(iss=client_id, sub=client_id, aud=base + '/token',
        iat=timestamp, exp=timestamp + 120, jti=secrets.token_urlsafe(24))
    message = b64(json.dumps({'alg': 'HS256'}).encode()) + '.' + b64(json.dumps(claims).encode())
    return message + '.' + b64(hmac.new(secret.encode(), message.encode(), hashlib.sha256).digest())


def obtain(base, registered, secret=None):
    client = Client(base)
    client_id = registered['client_id']
    redirect = registered['redirect_uris'][0]
    _, page, _, verifier = client.start_for(client_id, redirect, 'openid profile')
    status, _, headers = client.login(interaction_id(page))
    assert status == 303, status
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(headers['Location']).query)['code'][0]
    form = dict(grant_type='authorization_code', code=code, client_id=client_id,
        redirect_uri=redirect, code_verifier=verifier)
    if secret is not None:
        if registered['token_endpoint_auth_method'] == 'client_secret_post':
            form['client_secret'] = secret
        elif registered['token_endpoint_auth_method'] == 'client_secret_jwt':
            form.update(client_assertion=assertion(secret, client_id, base),
                client_assertion_type='urn:ietf:params:oauth:client-assertion-type:jwt-bearer')
    headers = {}
    if secret is not None and registered['token_endpoint_auth_method'] == 'client_secret_basic':
        import base64
        headers['Authorization'] = 'Basic ' + base64.b64encode((client_id + ':' + secret).encode()).decode()
    status, body, _ = client.request('/token', form, headers)
    assert status == 200, (status, body)
    tokens = json.loads(body)
    jwks = json.loads(client.request('/jwks')[1])
    id_token = tokens['id_token']
    if registered.get('id_token_encrypted_response_alg'):
        from authlib.jose import JsonWebEncryption
        id_token = JsonWebEncryption().deserialize_compact(id_token, hashlib.sha256(secret.encode()).digest())['payload'].decode()
    assert verified(id_token, jwks, registered['id_token_signed_response_alg'])['aud'] == client_id
    assert client.request('/me', headers={'Authorization': 'Bearer ' + tokens['access_token']})[0] == 200


def main():
    root = Path(__file__).resolve().parents[1]
    config = json.loads((root / 'config/demo.json').read_text(encoding='utf8'))
    config['features']['rpMetadataChoices'] = True
    with tempfile.TemporaryDirectory(prefix='moon-metadata-choices-') as tmp:
        directory = Path(tmp)
        path = directory / 'config.json'
        path.write_text(json.dumps(config), encoding='utf8')
        port = free_port()
        base = f'http://127.0.0.1:{port}'
        with open(directory / 'server.log', 'w+b') as log:
            def start():
                proc = subprocess.Popen([str(binary_path(root))], cwd=root,
                    env=server_environment(root, MOON_OIDC_CONFIG=str(path), MOON_OIDC_DATA=str(directory / 'data'), MOON_OIDC_PORT=str(port)),
                    stdout=log, stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
                wait_healthy(base, proc, log)
                return proc
            proc = start()
            try:
                metadata = dict(redirect_uris=['http://127.0.0.1:8080/callback'], scope='openid profile',
                    grant_types=['authorization_code'], response_types=['code'],
                    id_token_signing_alg_values_supported=['unsupported', 'ES256', 'RS256'],
                    token_endpoint_auth_methods_supported=['unsupported', 'none'])
                status, registered = request_json(base, '/reg', metadata)
                assert status == 201, (status, registered)
                assert registered['id_token_signed_response_alg'] == 'ES256'
                assert registered['token_endpoint_auth_method'] == 'none'
                assert 'id_token_signing_alg_values_supported' not in registered
                assert 'token_endpoint_auth_methods_supported' not in registered
                obtain(base, registered)
                print('PASS registered algorithm choices select ES256 and complete PKCE login with independently verified ID Token')
                management = urllib.parse.urlsplit(registered['registration_client_uri']).path
                token = registered['registration_access_token']
                changed = dict(metadata, client_id=registered['client_id'], id_token_signed_response_alg='RS256')
                status, updated = request_json(base, management, changed, token, 'PUT')
                assert status == 200 and updated['id_token_signed_response_alg'] == 'RS256', (status, updated)
                token = updated.get('registration_access_token', token)
                obtain(base, updated)
                stop(proc)
                proc = start()
                status, saved = request_json(base, management, token=token)
                assert status == 200 and saved['id_token_signed_response_alg'] == 'RS256', (status, saved)
                obtain(base, saved)
                print('PASS explicit preference wins on client update and the selected metadata survives restart')
                for offered in ['ES256', [], [''], [1], ['unsupported']]:
                    status, error = request_json(base, '/reg', dict(metadata, id_token_signing_alg_values_supported=offered))
                    assert status == 400 and error['error'] == 'invalid_client_metadata', (offered, status, error)
                status, error = request_json(base, '/reg', dict(metadata,
                    id_token_signed_response_alg='RS256', id_token_signing_alg_values_supported=['ES256']))
                assert status == 400 and error['error'] == 'invalid_client_metadata', (status, error)
                print('PASS malformed, unsupported and contradictory preferences are refused')
                status, jwt_client = request_json(base, '/reg', dict(metadata,
                    token_endpoint_auth_methods_supported=['client_secret_jwt'],
                    token_endpoint_auth_signing_alg_values_supported=['HS256']))
                assert status == 201 and jwt_client.get('client_secret'), (status, jwt_client)
                obtain(base, jwt_client, jwt_client['client_secret'])
                print('PASS negotiated client_secret_jwt receives a usable secret and authenticates its PKCE token exchange')
                for method in ['client_secret_basic', 'client_secret_post', 'none']:
                    status, encrypted_client = request_json(base, '/reg', dict(metadata,
                        token_endpoint_auth_methods_supported=[method], id_token_encrypted_response_alg='dir',
                        id_token_encrypted_response_enc='A256GCM'))
                    assert status == 201 and encrypted_client.get('client_secret'), (method, status, encrypted_client)
                    obtain(base, encrypted_client, encrypted_client['client_secret'])
                print('PASS Basic, POST and none clients use their issued JOSE secret to decrypt the ID Token while retaining their registered authentication method')
            finally:
                stop(proc)


if __name__ == '__main__':
    main()
