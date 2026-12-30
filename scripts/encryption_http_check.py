"""Independent Authlib JWE interoperability against the native issuer."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import urllib.parse

from authlib.jose import JsonWebEncryption, JsonWebKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from server_test_env import server_environment
from client_demo import Client, b64
from interaction_client import interaction_id
from restart_check import binary_path, free_port, stop, wait_healthy
from signing_http_check import verified


def main():
    root = Path(__file__).resolve().parents[1]
    algs = ['RSA-OAEP', 'RSA-OAEP-256', 'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW',
            'ECDH-ES+A256KW', 'A128KW', 'A192KW', 'A256KW', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW', 'dir']
    encs = ['A128GCM', 'A192GCM', 'A256GCM', 'A128CBC-HS256', 'A192CBC-HS384', 'A256CBC-HS512']
    config = json.loads((root / 'config/demo.json').read_text(encoding='utf8'))
    template = config['clients'][0]
    config['clients'] = []
    cases = []
    jwe = JsonWebEncryption(algorithms=algs + encs)
    for alg in algs:
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048) if alg.startswith('RSA') else ec.generate_private_key(ec.SECP256R1())
        pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        imported = JsonWebKey.import_key(pem)
        public = imported.as_dict(is_private=False)
        public.update(use='enc', kid='recipient-' + alg, alg=alg)
        for enc in encs:
            cid = 'enc-' + str(len(cases))
            symmetric = alg == 'dir' or alg.startswith('A')
            secret = 'client-secret-for-' + cid
            client = dict(template, client_id=cid, id_token_encrypted_response_alg=alg,
                          id_token_encrypted_response_enc=enc,
                          userinfo_signed_response_alg='RS256', userinfo_encrypted_response_alg=alg,
                          userinfo_encrypted_response_enc=enc)
            if symmetric:
                client.update(token_endpoint_auth_method='client_secret_jwt', client_secret_jwt_key=secret)
                size = {'A128GCM': 16, 'A192GCM': 24, 'A256GCM': 32, 'A128CBC-HS256': 32,
                        'A192CBC-HS384': 48, 'A256CBC-HS512': 64}[enc] if alg == 'dir' else int(alg[1:4]) // 8
                digest = hashlib.sha256 if size <= 32 else hashlib.sha384 if size <= 48 else hashlib.sha512
                decrypt_key = digest(secret.encode()).digest()[:size]
            else:
                client['client_jwks'] = [public]
                decrypt_key = imported
            config['clients'].append(client)
            cases.append((cid, alg, enc, secret if symmetric else None, decrypt_key))
    config['enabledJWA'] = {name: algs for name in ['idTokenEncryptionAlgValues', 'userinfoEncryptionAlgValues']}
    config['enabledJWA'].update({name: encs for name in ['idTokenEncryptionEncValues', 'userinfoEncryptionEncValues']})
    with tempfile.TemporaryDirectory(prefix='moon-jwe-http-') as directory:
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
                jwks = json.loads(Client(base).request('/jwks')[1])
                browser = Client(base)
                for cid, alg, enc, secret, decrypt_key in cases:
                    redirect = template['redirect_uris'][0]
                    _, page, _, verifier = browser.start_for(cid, redirect, 'openid profile')
                    status, _, headers = browser.login(interaction_id(page))
                    assert status == 303, (alg, enc, status)
                    code = urllib.parse.parse_qs(urllib.parse.urlsplit(headers['Location']).query)['code'][0]
                    form = dict(grant_type='authorization_code', client_id=cid, redirect_uri=redirect,
                                code=code, code_verifier=verifier)
                    if secret:
                        assertion = b64(json.dumps({'alg': 'HS256'}).encode()) + '.' + b64(json.dumps({
                            'iss': cid, 'sub': cid, 'aud': base, 'exp': int(time.time()) + 60,
                            'jti': secrets.token_hex(16)}).encode())
                        assertion += '.' + b64(hmac.new(secret.encode(), assertion.encode(), hashlib.sha256).digest())
                        form.update(client_assertion=assertion, client_assertion_type='urn:ietf:params:oauth:client-assertion-type:jwt-bearer')
                    status, body, _ = browser.request('/token', form)
                    tokens = json.loads(body)
                    assert status == 200, (alg, enc, tokens)
                    opened = jwe.deserialize_compact(tokens['id_token'], decrypt_key)
                    assert opened['header']['alg'] == alg and opened['header']['enc'] == enc
                    assert verified(opened['payload'].decode(), jwks, 'RS256')['sub'] == 'demo-user'
                    status, body, _ = browser.request('/me', headers={'Authorization': 'Bearer ' + tokens['access_token']})
                    assert status == 200, (alg, enc, body)
                    opened = jwe.deserialize_compact(body, decrypt_key)
                    assert verified(opened['payload'].decode(), jwks, 'RS256')['sub'] == 'demo-user'
                    print('PASS native issuer -> Authlib ' + alg + ' / ' + enc)
                print(f'PASS: independent HTTP JWE interoperability ({len(cases)} combinations, {2 * len(cases)} responses)')
            finally:
                stop(proc)


if __name__ == '__main__':
    main()
