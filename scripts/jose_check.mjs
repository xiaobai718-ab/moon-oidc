// Bidirectional JWT interoperability with Node's independent crypto backend.
// Temporary test keys are generated locally, never shared with the server.
import { generateKeyPairSync, createPrivateKey, createPublicKey, createHmac,
  randomBytes, sign, verify, constants } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';

const pairs = new Map();
const claims = { iss: 'interop-client', aud: 'https://interop.example', sub: 'interop-client',
  iat: 1000, exp: 2000, jti: 'interop-assertion', response_type: 'code', redirect_uri: 'https://rp.example/callback',
  scope: 'openid', code_challenge: 'A'.repeat(43), code_challenge_method: 'S256' };
const vectors = [];
const algs = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512',
  'ES256', 'ES384', 'ES512', 'Ed25519', 'EdDSA'];
function hash(alg) { return 'sha' + alg.slice(-3); }
function keyOptions(key, alg) {
  if (alg.startsWith('ES')) return { key, dsaEncoding: 'ieee-p1363' };
  if (alg.startsWith('PS')) return { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: +alg.slice(-3) / 8 };
  return key;
}
for (const alg of algs) {
  let privateJwk, publicJwk, signature, secret;
  if (alg.startsWith('HS')) {
    secret = randomBytes(32).toString('hex');
    privateJwk = publicJwk = { kty: 'oct', k: Buffer.from(secret).toString('base64url'), kid: alg, alg };
  } else {
    const family = alg.startsWith('RS') || alg.startsWith('PS') ? 'RSA' : alg.startsWith('ES') ? alg : 'Ed25519';
    if (!pairs.has(family)) {
      const pair = family === 'RSA' ? generateKeyPairSync('rsa', { modulusLength: 2048 })
        : family === 'Ed25519' ? generateKeyPairSync('ed25519')
        : generateKeyPairSync('ec', { namedCurve: { ES256: 'prime256v1', ES384: 'secp384r1', ES512: 'secp521r1' }[alg] });
      pairs.set(family, pair);
    }
    const pair = pairs.get(family);
    privateJwk = { ...pair.privateKey.export({ format: 'jwk' }), kid: alg, alg };
    publicJwk = { ...pair.publicKey.export({ format: 'jwk' }), kid: alg, alg };
  }
  const input = Buffer.from(JSON.stringify({ alg, kid: alg, typ: 'JWT' })).toString('base64url') + '.'
    + Buffer.from(JSON.stringify(claims)).toString('base64url');
  if (alg.startsWith('HS')) signature = createHmac(hash(alg), Buffer.from(privateJwk.k, 'base64url')).update(input).digest();
  else signature = sign(alg.startsWith('Ed') ? null : hash(alg), Buffer.from(input),
    keyOptions(createPrivateKey({ key: privateJwk, format: 'jwk' }), alg));
  vectors.push({ alg, private_jwk: privateJwk, public_jwk: publicJwk, secret, claims, token: input + '.' + signature.toString('base64url') });
}
mkdirSync('_build', { recursive: true });
writeFileSync('_build/jose-interop-input.json', JSON.stringify(vectors));
const result = spawnSync(process.platform === 'win32' ? 'moon.exe' : 'moon', ['run', '--target', 'native', 'tools/jose-interop'], { encoding: 'utf8' });
if (result.status !== 0) { process.stderr.write(result.stderr || result.stdout || 'Native JOSE utility failed'); process.exit(result.status || 1); }
const native = JSON.parse(readFileSync('_build/jose-interop-output.json', 'utf8'));
assert.equal(native.length, vectors.length);
for (const entry of native) {
  const { alg, public_jwk: key } = vectors.find(vector => vector.alg === entry.alg);
  const [header, payload, signature] = entry.token.split('.');
  assert.equal(JSON.parse(Buffer.from(header, 'base64url')).alg, alg);
  assert.deepEqual(JSON.parse(Buffer.from(payload, 'base64url')), claims);
  const input = Buffer.from(header + '.' + payload);
  if (alg.startsWith('HS')) assert.deepEqual(Buffer.from(signature, 'base64url'), createHmac(hash(alg), Buffer.from(key.k, 'base64url')).update(input).digest());
  else assert.ok(verify(alg.startsWith('Ed') ? null : hash(alg), input,
    keyOptions(createPublicKey({ key, format: 'jwk' }), alg), Buffer.from(signature, 'base64url')), alg);
  console.log('PASS Node ↔ MoonBit JWT ' + alg);
}
console.log(`PASS: bidirectional JOSE interoperability (${native.length} algorithms)`);
