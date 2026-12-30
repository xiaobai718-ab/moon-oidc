"""Authlib encrypts signed JAR; the native issuer opens it and completes PKCE."""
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

from authlib.jose import JsonWebEncryption
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from server_test_env import server_environment
from client_demo import Client, b64
from interaction_client import interaction_id
from restart_check import binary_path, free_port, stop, wait_healthy
from signing_http_check import verified


def assertion(secret, client_id, issuer):
    timestamp = int(time.time())
    claims = dict(iss=client_id, sub=client_id, aud=issuer,
        exp=timestamp+120, jti=secrets.token_urlsafe(24))
    message = b64(json.dumps({'alg': 'HS256'}).encode()) + '.' + b64(json.dumps(claims).encode())
    return message + '.' + b64(hmac.new(secret.encode(), message.encode(), hashlib.sha256).digest())


def main():
    root = Path(__file__).resolve().parents[1]
    algs = ['RSA-OAEP', 'RSA-OAEP-256', 'ECDH-ES', 'ECDH-ES+A128KW',
        'ECDH-ES+A192KW', 'ECDH-ES+A256KW', 'A128KW', 'A192KW', 'A256KW',
        'A128GCMKW', 'A192GCMKW', 'A256GCMKW', 'dir']
    encs = ['A128GCM', 'A192GCM', 'A256GCM', 'A128CBC-HS256', 'A192CBC-HS384', 'A256CBC-HS512']
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_numbers()
    jwk = dict(kty='EC', crv='P-256', kid='jar-signing',
        x=b64(public.x.to_bytes(32, 'big')), y=b64(public.y.to_bytes(32, 'big')))
    secret = 'native-request-encryption-client-secret'
    config = json.loads((root / 'config/demo.json').read_text(encoding='utf8'))
    template = config['clients'][0]
    config['clients'] = [dict(template, client_id='jar-client', token_endpoint_auth_method='client_secret_jwt',
        client_secret_jwt_key=secret, jwks={'keys': [jwk]}, request_object_signing_alg='ES256')]
    config['enabledJWA'] = dict(requestObjectEncryptionAlgValues=algs, requestObjectEncryptionEncValues=encs)
    jwe = JsonWebEncryption(algorithms=algs + encs)
    with tempfile.TemporaryDirectory(prefix='moon-request-encryption-') as tmp:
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
                jwks = json.loads(Client(base).request('/jwks')[1])
                def signed_request(verifier):
                    timestamp = int(time.time())
                    claims = dict(iss='jar-client', aud=base, exp=timestamp+120, iat=timestamp,
                        client_id='jar-client', redirect_uri=template['redirect_uris'][0],
                        response_type='code', scope='openid profile', state='jar-state',
                        code_challenge=b64(hashlib.sha256(verifier.encode()).digest()), code_challenge_method='S256')
                    message = b64(json.dumps(dict(alg='ES256', kid='jar-signing')).encode()) + '.' + b64(json.dumps(claims).encode())
                    r, s = decode_dss_signature(key.sign(message.encode(), ec.ECDSA(hashes.SHA256())))
                    return (message + '.' + b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))).encode()
                def envelope(alg, enc, curve, verifier):
                    header = dict(alg=alg, enc=enc, cty='JWT')
                    if alg == 'dir' or alg.startswith('A'):
                        size = {'A128GCM': 16, 'A192GCM': 24, 'A256GCM': 32,
                            'A128CBC-HS256': 32, 'A192CBC-HS384': 48, 'A256CBC-HS512': 64}[enc] if alg == 'dir' else int(alg[1:4])//8
                        digest = hashlib.sha256 if size <= 32 else hashlib.sha384 if size <= 48 else hashlib.sha512
                        recipient = digest(secret.encode()).digest()[:size]
                    else:
                        recipient = next(k for k in jwks['keys'] if k.get('use') == 'enc' and
                            (k['kty'] == 'RSA' if alg.startswith('RSA') else k.get('crv') == curve))
                        header['kid'] = recipient['kid']
                    return jwe.serialize_compact(header, signed_request(verifier), recipient).decode()
                def complete(encrypted, verifier, par=False):
                    client = Client(base)
                    if par:
                        form = dict(client_id='jar-client', request=encrypted,
                            client_assertion=assertion(secret, 'jar-client', base),
                            client_assertion_type='urn:ietf:params:oauth:client-assertion-type:jwt-bearer')
                        status, body, _ = client.request('/request', form)
                        assert status == 201, (status, body)
                        query = dict(client_id='jar-client', request_uri=json.loads(body)['request_uri'])
                    else:
                        query = dict(client_id='jar-client', request=encrypted)
                    status, page, _ = client.interaction_page(client.request('/auth?' + urllib.parse.urlencode(query)))
                    assert status == 200, (status, page)
                    status, _, headers = client.login(interaction_id(page))
                    assert status == 303, status
                    params = urllib.parse.parse_qs(urllib.parse.urlsplit(headers['Location']).query)
                    assert params['state'] == ['jar-state'], params
                    form = dict(grant_type='authorization_code', code=params['code'][0], client_id='jar-client',
                        redirect_uri=template['redirect_uris'][0], code_verifier=verifier,
                        client_assertion=assertion(secret, 'jar-client', base),
                        client_assertion_type='urn:ietf:params:oauth:client-assertion-type:jwt-bearer')
                    status, body, _ = client.request('/token', form)
                    assert status == 200, (status, body)
                    tokens = json.loads(body)
                    assert verified(tokens['id_token'], jwks, 'RS256')['aud'] == 'jar-client'
                    assert client.request('/me', headers={'Authorization': 'Bearer ' + tokens['access_token']})[0] == 200
                count = 0
                for alg in algs:
                    if os.environ.get('JWE_TEST_ALG') and alg != os.environ['JWE_TEST_ALG']:
                        continue
                    curves = ['P-256', 'P-384', 'P-521'] if alg.startswith('ECDH') else [None]
                    for curve in curves:
                        if os.environ.get('JWE_TEST_CURVE') and curve != os.environ['JWE_TEST_CURVE']:
                            continue
                        for enc in encs:
                            verifier = secrets.token_urlsafe(32)
                            encrypted = envelope(alg, enc, curve, verifier)
                            try:
                                complete(encrypted, verifier)
                            except Exception:
                                print('FAIL encrypted JAR', alg, curve, enc, flush=True)
                                (root / '_build/request-encryption-repro.json').write_text(json.dumps(dict(
                                    token=encrypted, alg=alg, enc=enc,
                                    keys=json.loads((directory / 'data/enc-ec-extra.json').read_text(encoding='utf8')))), encoding='utf8')
                                raise
                            count += 1
                        print('PASS Authlib encrypted JAR -> native issuer ' + alg + (' / ' + curve if curve else ''))
                verifier = secrets.token_urlsafe(32)
                complete(envelope('dir', 'A256GCM', None, verifier), verifier, par=True)
                print(f'PASS {count} encrypted JAR combinations plus symmetric encrypted PAR, PKCE, ID Token and UserInfo')
            finally:
                stop(proc)


if __name__ == '__main__':
    main()
