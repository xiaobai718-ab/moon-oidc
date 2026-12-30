"""Verify issuer-selected JOSE algorithms through real HTTP using cryptography."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import urllib.parse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from server_test_env import server_environment
from client_demo import Client, unb64
from restart_check import binary_path, free_port, stop, wait_healthy


def verified(token, jwks, expected):
    head, body, signature = token.split('.')
    header = json.loads(unb64(head))
    assert header['alg'] == expected, header
    key = next(k for k in jwks['keys'] if k.get('kid') == header['kid'])
    assert key.get('alg', expected) == expected
    message, signature = (head + '.' + body).encode(), unb64(signature)
    if expected.startswith(('RS', 'PS')):
        public = rsa.RSAPublicNumbers(int.from_bytes(unb64(key['e']), 'big'), int.from_bytes(unb64(key['n']), 'big')).public_key()
        digest = {'256': hashes.SHA256, '384': hashes.SHA384, '512': hashes.SHA512}[expected[-3:]]()
        scheme = padding.PKCS1v15() if expected.startswith('RS') else padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size)
        public.verify(signature, message, scheme, digest)
    elif expected.startswith('ES'):
        curve, digest = {'ES256': (ec.SECP256R1(), hashes.SHA256()), 'ES384': (ec.SECP384R1(), hashes.SHA384()), 'ES512': (ec.SECP521R1(), hashes.SHA512())}[expected]
        public = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64(key['x']), 'big'), int.from_bytes(unb64(key['y']), 'big'), curve).public_key()
        width = len(signature) // 2
        public.verify(encode_dss_signature(int.from_bytes(signature[:width], 'big'), int.from_bytes(signature[width:], 'big')), message, ec.ECDSA(digest))
    else:
        ed25519.Ed25519PublicKey.from_public_bytes(unb64(key['x'])).verify(signature, message)
    return json.loads(unb64(body))


def main():
    root = Path(__file__).resolve().parents[1]
    algs = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'Ed25519', 'EdDSA']
    config = json.loads((root / 'config/demo.json').read_text(encoding='utf8'))
    template = config['clients'][0]
    config['clients'] = [dict(template, client_id='sign-' + alg, id_token_signed_response_alg=alg,
        userinfo_signed_response_alg=alg, introspection_signed_response_alg=alg, authorization_signed_response_alg=alg)
        for alg in algs]
    config['enabledJWA'] = {purpose: algs for purpose in ['idTokenSigningAlgValues', 'userinfoSigningAlgValues', 'introspectionSigningAlgValues', 'authorizationSigningAlgValues']}
    with tempfile.TemporaryDirectory(prefix='moon-signing-http-') as directory:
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
                for alg in algs:
                    client = Client(base)
                    cid, redirect = 'sign-' + alg, template['redirect_uris'][0]
                    _, page, params, verifier = client.start_for(cid, redirect, 'openid profile')
                    from interaction_client import interaction_id
                    status, _, headers = client.login(interaction_id(page))
                    assert status == 303, (alg, status)
                    code = urllib.parse.parse_qs(urllib.parse.urlsplit(headers['Location']).query)['code'][0]
                    status, tokens = client.exchange_for(cid, redirect, code, verifier)
                    assert status == 200, (alg, tokens)
                    assert verified(tokens['id_token'], jwks, alg)['sub'] == 'demo-user'
                    status, info, _ = client.request('/me', headers={'Authorization': 'Bearer ' + tokens['access_token']})
                    assert status == 200, (alg, status, info)
                    assert verified(info, jwks, alg)['sub'] == 'demo-user'
                    status, introspection, _ = client.request('/token/introspection', {'client_id': cid, 'token': tokens['access_token']}, {'Accept': 'application/token-introspection+jwt'})
                    assert status == 200 and verified(introspection, jwks, alg)['token_introspection']['active']
                    params.update(response_mode='query.jwt', prompt='none')
                    status, _, headers = client.request('/auth?' + urllib.parse.urlencode(params))
                    assert status == 303
                    jarm = urllib.parse.parse_qs(urllib.parse.urlsplit(headers['Location']).query)['response'][0]
                    assert verified(jarm, jwks, alg)['code']
                    status, page, _ = client.request('/session/end?' + urllib.parse.urlencode({'id_token_hint': tokens['id_token'], 'client_id': cid}))
                    assert status == 200 and 'xsrf' in page, (alg, status, page)
                    print('PASS real HTTP ID Token / UserInfo / introspection / JARM ' + alg)
                print(f'PASS: signing HTTP interoperability ({len(algs)} algorithms, {len(algs) * 4} signatures)')
            finally:
                stop(proc)


if __name__ == '__main__':
    main()
