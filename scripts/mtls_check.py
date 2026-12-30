"""Real HTTP TLS-terminator evidence, certificate auth, and token binding checks."""
import base64
import datetime
import json
import os
from pathlib import Path
import subprocess
import tempfile
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from server_test_env import server_environment
from client_demo import Client, b64
from interaction_client import interaction_id
from restart_check import binary_path, free_port, stop, wait_healthy


def certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'client.example')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('client.example')]), critical=False)
        .sign(key, hashes.SHA256()))
    public = key.public_key().public_numbers()
    jwk = dict(kty='EC', crv='P-256', x=b64(public.x.to_bytes(32, 'big')),
        y=b64(public.y.to_bytes(32, 'big')), x5c=[base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()])
    return cert.public_bytes(serialization.Encoding.PEM).decode(), jwk


def main():
    root = Path(__file__).resolve().parents[1]
    pem, jwk = certificate()
    other, _ = certificate()
    config = json.loads((root / 'config/demo.json').read_text(encoding='utf8'))
    template = config['clients'][0]
    config['clients'] = [dict(template, client_id='self-cert', token_endpoint_auth_method='self_signed_tls_client_auth', client_jwks=[jwk]),
        dict(template, client_id='pki-cert', token_endpoint_auth_method='tls_client_auth', tls_client_auth_san_dns='client.example')]
    config.update(trust_proxy_client_cert=True, certificate_bound_access_tokens=True)
    config['features']['mTLS'] = dict(enabled=True, selfSignedTlsClientAuth=True, tlsClientAuth=True)
    with tempfile.TemporaryDirectory(prefix='moon-mtls-') as directory:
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
                def exchange(cid, headers):
                    client = Client(base)
                    redirect = template['redirect_uris'][0]
                    _, page, _, verifier = client.start_for(cid, redirect, 'openid profile')
                    status, _, response = client.login(interaction_id(page))
                    assert status == 303, status
                    code = urllib.parse.parse_qs(urllib.parse.urlsplit(response['Location']).query)['code'][0]
                    status, body, _ = client.request('/token', dict(grant_type='authorization_code', client_id=cid,
                        redirect_uri=redirect, code=code, code_verifier=verifier), headers)
                    return status, json.loads(body)
                presented = {'X-Client-Cert': urllib.parse.quote(pem, safe='')}
                status, tokens = exchange('self-cert', presented)
                assert status == 200, tokens
                client = Client(base)
                assert client.request('/me', headers=dict(presented, Authorization='Bearer ' + tokens['access_token']))[0] == 200
                assert client.request('/me', headers={'Authorization': 'Bearer ' + tokens['access_token']})[0] == 401
                assert client.request('/me', headers={'Authorization': 'Bearer ' + tokens['access_token'],
                    'X-Client-Cert': urllib.parse.quote(other, safe='')})[0] == 401
                print('PASS self-signed certificate auth and matching certificate-bound UserInfo')
                status, error = exchange('self-cert', {})
                assert status == 401 and error['error'] == 'invalid_client', (status, error)
                status, error = exchange('self-cert', {'X-Client-Cert': urllib.parse.quote(other, safe='')})
                assert status == 401 and error['error'] == 'invalid_client', (status, error)
                print('PASS missing and unregistered certificates cannot authenticate')
                status, error = exchange('pki-cert', presented)
                assert status == 401 and error['error'] == 'invalid_client', (status, error)
                status, tokens = exchange('pki-cert', dict(presented, **{'X-Client-Cert-Verify': 'SUCCESS'}))
                assert status == 200, (status, tokens)
                print('PASS PKI requires authorized TLS evidence and certificate SAN matching')
            finally:
                stop(proc)


if __name__ == '__main__':
    main()
