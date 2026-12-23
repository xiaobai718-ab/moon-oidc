// Upstream reference host for the differential corpus.
//
// Runs oidc-provider@9.16.1 (commit 6b5d64a4028a641e0f372bea4338394dc506cddc)
// with the same logical configuration the MoonOIDC side uses in
// tests/differential/run.mbtx: the same client ids, redirect URIs, scopes, user
// and PKCE pair, so the two servers can be driven by the same scenario list and
// their observations compared member by member.
//
// The upstream checkout lives in .reference/node-oidc-provider (gitignored):
//
//   git clone https://github.com/panva/node-oidc-provider .reference/node-oidc-provider
//   git -C .reference/node-oidc-provider checkout 6b5d64a4028a641e0f372bea4338394dc506cddc
//   cd .reference/node-oidc-provider && npm ci
//
//   node tests/differential/upstream/server.mjs
//
// Environment: DIFF_PORT (default 43202), DIFF_ISSUER (default the port above).
// Only for tests: the reference server is never part of the MoonOIDC runtime.

import { pathToFileURL } from 'node:url';
import { fileURLToPath } from 'node:url';

const referenceRoot = process.env.DIFF_REFERENCE
  ?? fileURLToPath(new URL('../../../.reference/node-oidc-provider/', import.meta.url));
const { default: Provider } = await import(
  pathToFileURL(referenceRoot + 'lib/index.js').href
);

const port = Number(process.env.DIFF_PORT ?? 43202);
const issuer = process.env.DIFF_ISSUER ?? `http://127.0.0.1:${port}`;

// The same demo account the MoonOIDC differential config declares
// (config in run.mbtx: sub diff-user, name "Alice (diff)", email
// alice@example.test, email_verified true).
const accounts = new Map([
  ['diff-user', {
    accountId: 'diff-user',
    claims: async () => ({
      sub: 'diff-user',
      name: 'Alice (diff)',
      email: 'alice@example.test',
      email_verified: true,
    }),
  }],
]);

// A fixed signing key so the reference server can sign without fetching anything.
// It is taken from the upstream checkout's own example configuration at runtime,
// so no key material is copied into this repository.
const { default: exampleConfiguration } = await import(
  pathToFileURL(referenceRoot + 'example/support/configuration.js').href
);
const jwks = exampleConfiguration.jwks;

const configuration = {
  clients: [
    {
      client_id: 'diff-web',
      redirect_uris: ['http://127.0.0.1:8099/callback'],
      post_logout_redirect_uris: ['http://127.0.0.1:8099/after-logout'],
      grant_types: [
        'authorization_code', 'refresh_token', 'client_credentials',
        'urn:ietf:params:oauth:grant-type:device_code',
        // CIBA is deliberately not registered here. Upstream's
        // checkClientGrantType (lib/actions/authorization/client.js) refuses the
        // backchannel endpoint for a client without the grant; D-047 aligns
        // MoonOIDC with that, so the refusal is compared, not skipped.
      ],
      response_types: ['code', 'code id_token'],
      // A public client, matching the MoonOIDC differential config: the comparison is
      // about protocol behaviour, and a public client needs no credential on /token.
      token_endpoint_auth_method: 'none',
      'urn:example:client:tier': 'corporate',
    },
    {
      client_id: 'diff-pairwise',
      redirect_uris: ['http://127.0.0.1:8099/pairwise'],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      subject_type: 'pairwise',
    },
    {
      // A public client that registered the CIBA grant: the success path D-047
      // must keep working. Upstream's client schema requires
      // backchannel_token_delivery_mode for a CIBA-grant client (poll is the
      // default the MoonOIDC engine implements).
      client_id: 'diff-ciba',
      redirect_uris: ['http://127.0.0.1:8099/ciba-cb'],
      grant_types: ['urn:openid:params:grant-type:ciba'],
      response_types: [],
      token_endpoint_auth_method: 'none',
      backchannel_token_delivery_mode: 'poll',
    },
  ],
  // The MoonOIDC differential config turns on the features it implements, so the
  // reference server must expose the same surface for the comparison to be fair.
  features: {
    devInteractions: { enabled: true },
    deviceFlow: { enabled: true },
    revocation: { enabled: true },
    introspection: { enabled: true },
    registration: { enabled: true },
    registrationManagement: { enabled: true },
    pushedAuthorizationRequests: { enabled: true },
    backchannelLogout: { enabled: true },
    rpInitiatedLogout: { enabled: true },
    ciba: {
      enabled: true,
      // The fixed reference host maps the login_hint straight to the demo
      // account id (diff-user) and needs no device trigger in poll mode. Without
      // these hooks upstream's defaults throw `not implemented` for a request
      // that actually registered the CIBA grant.
      processLoginHint: async (_ctx, loginHint) => loginHint,
      verifyUserCode: async () => {},
      validateRequestContext: async () => {},
      triggerAuthenticationDevice: async () => {},
    },
    clientCredentials: { enabled: true },
    claimsParameter: { enabled: true },
    requestObjects: { enabled: true },
    jwtResponseModes: { enabled: true },
    resourceIndicators: { enabled: true },
    richAuthorizationRequests: { enabled: true },
    dPoP: { enabled: true },
    encryption: { enabled: true },
    jwtIntrospection: { enabled: true },
    jwtUserinfo: { enabled: true },
    webMessageResponseMode: { enabled: true },
  },
  // Upstream's enableHttpPostMethods requires SameSite=None on the long cookie.
  enableHttpPostMethods: true,
  cookies: { long: { sameSite: 'none' } },
  subjectTypes: ['public', 'pairwise'],
  pairwiseIdentifier: async (_ctx, sub) => `pw-${sub}`,
  extraClientMetadata: { properties: ['urn:example:client:tier'] },
  claims: {
    openid: ['sub'],
    profile: ['name'],
    email: ['email', 'email_verified'],
  },
  jwks,
  findAccount: async (_ctx, id) => accounts.get(id),
};

const provider = new Provider(issuer, configuration);
provider.proxy = false;

// A health probe the driver waits on, matching the MoonOIDC host's /health.
const server = provider.listen(port, '127.0.0.1', () => {
  console.log(`upstream reference listening on ${issuer}`);
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
process.on('SIGINT', () => server.close(() => process.exit(0)));
