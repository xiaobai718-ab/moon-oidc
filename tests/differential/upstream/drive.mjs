// Differential scenario driver: records normalized observations from one server.
//
//   node tests/differential/upstream/drive.mjs --base http://127.0.0.1:43202 --out upstream.json
//   node tests/differential/upstream/drive.mjs --base http://127.0.0.1:43181 --out moonoidc.json
//   node tests/differential/upstream/drive.mjs --compare upstream.json moonoidc.json
//
// The driver does not know which implementation it is talking to. It performs the
// same logical steps against both and records what it observed, normalizing
// random bytes by kind (a code is "a code", never these bytes) and comparing
// lifetimes as windows against each token's own iat. --compare then reports every
// member where the two observations disagree, which is exactly a divergence.
//
// The report format is moonoidc.differential-observations/1.

import { readFile, writeFile } from 'node:fs/promises';

const argv = process.argv.slice(2);
const argOf = (name) => {
  const at = argv.indexOf(name);
  return at >= 0 ? argv[at + 1] : undefined;
};

const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
const REDIRECT = 'http://127.0.0.1:8099/callback';
const PAIRWISE_REDIRECT = 'http://127.0.0.1:8099/pairwise';
const LOGOUT_URI = 'http://127.0.0.1:8099/after-logout';

// A cookie jar small enough to read: one jar per browser "session".
class Jar {
  constructor() { this.cookies = new Map(); }
  store(headers) {
    for (const raw of headers.getSetCookie?.() ?? []) {
      const parts = raw.split(';').map((part) => part.trim());
      const pair = parts[0];
      const at = pair.indexOf('=');
      if (at <= 0) continue;
      // Upstream scopes its interaction cookies to the exact route they belong to
      // (`path=/interaction/<uid>`), so the path has to be kept.
      const pathPart = parts.find((part) => part.toLowerCase().startsWith('path='));
      const path = pathPart ? pathPart.slice(5) : '/';
      this.cookies.set(pair.slice(0, at).trim(), { value: pair.slice(at + 1), path });
    }
  }
  header(url) {
    const path = url ? new URL(url).pathname : '/';
    return [...this.cookies]
      .filter(([, cookie]) => path.startsWith(cookie.path))
      .map(([name, cookie]) => `${name}=${cookie.value}`)
      .join('; ');
  }
}

async function request(jar, method, url, { body, headers = {}, follow = false } = {}) {
  if (process.env.DIFF_VERBOSE) console.error(`[driver] ${method} ${url}`);
  const allHeaders = { ...headers };
  const cookie = jar?.header(url);
  if (cookie) allHeaders.cookie = cookie;
  const response = await fetch(url, {
    method,
    headers: allHeaders,
    body,
    redirect: follow ? 'follow' : 'manual',
    // Fail fast instead of hanging the whole run on a server that never sends
    // headers; the thrown error names the request that stalled.
    signal: AbortSignal.timeout(15_000),
  });
  jar?.store(response.headers);
  const text = await response.text();
  return {
    status: response.status,
    headers: response.headers,
    location: response.headers.get('location') ?? '',
    text,
  };
}

function paramsOf(location) {
  const out = new Map();
  const hashAt = location.indexOf('#');
  const queryAt = location.indexOf('?');
  let raw = '';
  if (hashAt >= 0) raw = location.slice(hashAt + 1);
  else if (queryAt >= 0) raw = location.slice(queryAt + 1);
  for (const [k, v] of new URLSearchParams(raw)) if (!out.has(k)) out.set(k, v);
  return out;
}

function shape(value) {
  if (typeof value !== 'string') return typeof value;
  if (value.split('.').length === 3 && value.length > 40) return 'a JWT';
  if (value.length >= 20) return 'a token';
  return value;
}

function jwtPayload(token) {
  if (typeof token !== 'string' || token.split('.').length !== 3) return undefined;
  try {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
  } catch { return undefined; }
}

function json(text) {
  try { return JSON.parse(text); } catch { return undefined; }
}

// Whether an ID Token protected header's `kid` names a key in the local JWKS
// whose algorithm and use match the header. The two deployments sign with their
// own keys (D-042), so the raw kid must never be compared; what must be compared
// is that the kid is associated with a signing key of the right algorithm.
function kidVerified(jwksKeys, header) {
  if (!header || typeof header.kid !== 'string' || !Array.isArray(jwksKeys)) {
    return false;
  }
  return jwksKeys.some((key) =>
    key.kid === header.kid
    && (key.alg === undefined || key.alg === header.alg)
    && (key.use === undefined || key.use === 'sig'),
  );
}

// Discovery members: sorted names, plus the values that carry a contract.
function metadataObservation(metadata) {
  if (!metadata) return { present: false };
  const names = Object.keys(metadata).sort();
  const pick = (name) => metadata[name];
  return {
    present: true,
    members: names,
    response_types_supported: pick('response_types_supported'),
    response_modes_supported: pick('response_modes_supported'),
    grant_types_supported: pick('grant_types_supported'),
    subject_types_supported: pick('subject_types_supported'),
    token_endpoint_auth_methods_supported: pick('token_endpoint_auth_methods_supported'),
    code_challenge_methods_supported: pick('code_challenge_methods_supported'),
    claims_parameter_supported: pick('claims_parameter_supported'),
    authorization_response_iss_parameter_supported:
      pick('authorization_response_iss_parameter_supported'),
    request_parameter_supported: pick('request_parameter_supported'),
    request_uri_parameter_supported: pick('request_uri_parameter_supported'),
    backchannel_logout_supported: pick('backchannel_logout_supported'),
    backchannel_logout_session_supported: pick('backchannel_logout_session_supported'),
    authorization_endpoint: pick('authorization_endpoint'),
    token_endpoint: pick('token_endpoint'),
    userinfo_endpoint: pick('userinfo_endpoint'),
    jwks_uri: pick('jwks_uri'),
    registration_endpoint: pick('registration_endpoint'),
    revocation_endpoint: pick('revocation_endpoint'),
    introspection_endpoint: pick('introspection_endpoint'),
    end_session_endpoint: pick('end_session_endpoint'),
    device_authorization_endpoint: pick('device_authorization_endpoint'),
    pushed_authorization_request_endpoint: pick('pushed_authorization_request_endpoint'),
    backchannel_authentication_endpoint: pick('backchannel_authentication_endpoint'),
  };
}

function corsObservation(response, origin) {
  return {
    status: response.status,
    allow_origin: response.headers.get('access-control-allow-origin') ?? '',
    allow_methods: response.headers.get('access-control-allow-methods') ?? '',
    allow_headers: response.headers.get('access-control-allow-headers') ?? '',
    max_age: response.headers.get('access-control-max-age') ?? '',
    expose: response.headers.get('access-control-expose-headers') ?? '',
    vary: response.headers.get('vary') ?? '',
    origin,
  };
}

function authorizeUrl(base, redirectUri, extra = [], clientId = 'diff-web') {
  const fields = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid profile',
    state: 'diff-state',
    nonce: 'diff-nonce',
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256',
  });
  for (const [k, v] of extra) fields.set(k, v);
  return `${base}/auth?${fields}`;
}

// The two hosts expose different interaction surfaces: MoonOIDC posts a single
// /login form, upstream's devInteractions walks /interaction/:uid twice (login,
// then consent). The driver detects which one it is talking to and drives it.
async function obtainCode(base, jar, { redirectUri = REDIRECT, extra = [] } = {}) {
  // A restart is retried with a fresh browser jar: upstream's devInteractions resume
  // route is single-use, so a stale interaction cookie would otherwise be reused.
  // The resume route also intermittently stalls (never sends headers), which is a
  // reference-server quirk rather than a protocol divergence, so a stalled attempt
  // is retried the same way instead of aborting the whole report.
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const attemptJar = attempt === 0 ? jar : new Jar();
    try {
      const result = await walk(base, attemptJar, redirectUri, extra);
      if (result.note !== 'restart') return result;
    } catch (error) {
      if (attempt === 3) {
        return { code: '', params: new Map(), note: `interaction failed: ${error.name}` };
      }
    }
  }
  return { code: '', params: new Map(), note: 'upstream resume kept failing' };
}

async function walk(base, jar, redirectUri, extra) {
  const isClientRedirect = (location) =>
    location.startsWith(redirectUri) || location.startsWith(PAIRWISE_REDIRECT);
  let page = await request(jar, 'GET', authorizeUrl(base, redirectUri, extra));
  // Upstream devInteractions walks a chain: /auth → /interaction/:uid (login) →
  // /auth/:uid → /interaction/:uid (consent) → the client. MoonOIDC answers the
  // whole thing with one form. Follow redirects until a page or the client URI.
  for (let step = 0; step < 10; step += 1) {
    if (page.status === 200) {
      // Both hosts now serve the interaction form from its own route, so the form's
      // own action and hidden prompt field say what to submit.
      const action = /action=['"]([^'"]+)['"]/.exec(page.text)?.[1];
      const prompt = /name=['"]prompt['"] value=['"]([^'"]+)['"]/.exec(page.text)?.[1];
      if (action && prompt) {
        // Upstream's login form posts `login`; MoonOIDC's posts `username`. Send both
        // so the same driver works against either, and echo the consent decision.
        // Upstream's consent form posts only the prompt; MoonOIDC's consent page posts
        // its decision. Send the prompt alone when the form has no consent button.
        const hasConsentButton = /name=['"]consent['"]/.test(page.text);
        const body = prompt === 'consent'
          ? (hasConsentButton
            ? new URLSearchParams({ prompt: 'consent', consent: 'yes' })
            : new URLSearchParams({ prompt: 'consent' }))
          // Upstream's devInteractions logs in with the account id it is given, and
          // the reference host registers `diff-user`; MoonOIDC's page takes a username
          // and its differential config names the same account `alice`. Send both.
          : new URLSearchParams({
            prompt: 'login',
            login: 'diff-user',
            username: 'alice',
            password: 'demo-password',
            consent: 'yes',
          });
        const posted = await request(jar, 'POST', new URL(action, base).href, {
          body: body.toString(),
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
        });
        if (posted.status >= 500) {
          return { code: '', params: new Map(), note: 'restart' };
        }
        if (isClientRedirect(posted.location)) {
          const params = paramsOf(posted.location);
          return { code: params.get('code') ?? '', params, note: '' };
        }
        page = posted;
        continue;
      }
      return { code: '', params: new Map(), note: 'no interaction form' };
    }
    if (page.status === 302 || page.status === 303) {
      if (isClientRedirect(page.location)) {
        const params = paramsOf(page.location);
        return { code: params.get('code') ?? '', params, note: '' };
      }
      if (!page.location) return { code: '', params: new Map(), note: 'redirect without location' };
      const next = new URL(page.location, base).href;
      page = await request(jar, 'GET', next);
      // Upstream's devInteractions resume route is single-use and fails once its
      // interaction cookie has been consumed by an earlier step; restart the flow
      // rather than reporting the server's own 500 as a protocol observation.
      if (page.status >= 500) {
        return { code: '', params: new Map(), note: 'restart' };
      }
      continue;
    }
    return page.status >= 500
      ? { code: '', params: new Map(), note: 'restart' }
      : { code: '', params: new Map(), note: `unexpected status ${page.status}` };
  }
  return { code: '', params: new Map(), note: 'interaction did not converge' };
}

function tokenRequest(base, fields, headers = {}) {
  return request(null, 'POST', `${base}/token`, {
    body: new URLSearchParams(fields).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
  });
}

async function observe(base) {
  const observations = {};
  const notes = [];
  // `undefined` values would be dropped by JSON.stringify, so the written report
  // would silently have one fewer observation than the in-memory one (75 vs 74).
  // Store an explicit null instead so the count is stable before and after
  // serialization and a missing observation is reported, never skipped.
  const put = (id, value) => { observations[id] = value === undefined ? null : value; };
  const jar = new Jar();
  const origin = 'https://rp.example.com';
  const redirectOrigin = 'http://127.0.0.1:8099';

  // ---- discovery ----
  const discovery = await request(null, 'GET', `${base}/.well-known/openid-configuration`);
  const metadata = json(discovery.text);
  put('discovery.status', discovery.status);
  put('discovery.content_type', discovery.headers.get('content-type') ?? '');
  put('discovery.metadata', metadataObservation(metadata));
  put('discovery.issuer', metadata?.issuer);

  const oauth = await request(null, 'GET', `${base}/.well-known/oauth-authorization-server`);
  const oauthMetadata = json(oauth.text);
  put('discovery.oauth_route_status', oauth.status);
  put('discovery.oauth_route_issuer', oauthMetadata?.issuer);
  put('discovery.oauth_route_token_endpoint', oauthMetadata?.token_endpoint);

  const jwks = await request(null, 'GET', `${base}/jwks`);
  const jwksBody = json(jwks.text);
  const jwksKeys = jwksBody?.keys ?? [];
  put('jwks.status', jwks.status);
  put('jwks.key_count', Array.isArray(jwksBody?.keys) ? jwksBody.keys.length : -1);
  put('jwks.has_private_material', Boolean(
    jwksBody?.keys?.some((key) => key.d !== undefined || key.p !== undefined),
  ));
  put('jwks.kty', (jwksBody?.keys ?? []).map((key) => key.kty).sort());

  // ---- CORS profiles ----
  const corsGet = (path) => request(null, 'GET', `${base}${path}`, { headers: { origin } });
  const corsOptions = (path, verb, requested) => request(null, 'OPTIONS', `${base}${path}`, {
    headers: {
      origin,
      'access-control-request-method': verb,
      'access-control-request-headers': requested,
    },
  });
  for (const path of ['/.well-known/openid-configuration', '/jwks']) {
    const id = path === '/jwks' ? 'jwks' : 'discovery';
    put(`cors.${id}_get`, corsObservation(await corsGet(path), origin));
    put(`cors.${id}_preflight`, corsObservation(await corsOptions(path, 'GET', 'foo'), origin));
  }
  for (const [id, path] of [
    ['token', '/token'],
    ['par', '/request'],
    ['revocation', '/token/revocation'],
    ['introspection', '/token/introspection'],
    ['device', '/device/auth'],
  ]) {
    put(`cors.${id}_preflight`, corsObservation(
      await corsOptions(path, 'POST', 'authorization,dpop'), origin,
    ));
  }

  // ---- authorization request validation ----
  const unconfigured = await request(null, 'GET', authorizeUrl(base, REDIRECT, [], 'diff-web')
    .replace('response_type=code', 'response_type=code+token'));
  put('authorization.unconfigured_response_type', {
    status: unconfigured.status,
    error: paramsOf(unconfigured.location).get('error') ?? '',
    state: paramsOf(unconfigured.location).get('state') ?? '',
    in_fragment: unconfigured.location.includes('#'),
  });

  const unknownClient = await request(null, 'GET', authorizeUrl(base, REDIRECT, [], 'nope'));
  put('authorization.unknown_client', {
    status: unknownClient.status,
    content_type: unknownClient.headers.get('content-type') ?? '',
    error: json(unknownClient.text)?.error ?? '',
  });

  const badRedirect = await request(null, 'GET', authorizeUrl(base, 'http://evil.example/cb'));
  put('authorization.unregistered_redirect', {
    status: badRedirect.status,
    content_type: badRedirect.headers.get('content-type') ?? '',
    error: json(badRedirect.text)?.error ?? '',
  });

  // ---- POST /auth (enableHttpPostMethods) ----
  const authFields = new URL(authorizeUrl(base, REDIRECT, [['prompt', 'login']])).search.slice(1);
  const postAuth = await request(null, 'POST', `${base}/auth`, {
    body: authFields,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  put('authorization.http_post', {
    status: postAuth.status,
    renders_interaction: postAuth.text.includes('interaction') || postAuth.status === 303,
  });
  const postAuthQuery = await request(null, 'POST', `${base}/auth?${authFields}`, {
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  put('authorization.http_post_ignores_query', {
    status: postAuthQuery.status,
    content_type: postAuthQuery.headers.get('content-type') ?? '',
    error: json(postAuthQuery.text)?.error ?? '',
  });
  const postAuthJson = await request(null, 'POST', `${base}/auth`, {
    body: '{}',
    headers: { 'content-type': 'application/json' },
  });
  put('authorization.http_post_content_type', {
    status: postAuthJson.status,
    content_type: postAuthJson.headers.get('content-type') ?? '',
    error: json(postAuthJson.text)?.error ?? '',
  });

  // ---- code + PKCE happy path ----
  const login = await obtainCode(base, jar);
  if (login.note) notes.push(`happy path: ${login.note}`);
  put('authorize.code_issued', Boolean(login.code));
  put('authorize.state_echoed', login.params.get('state') ?? '');
  put('authorize.has_iss_parameter', login.params.has('iss'));

  const exchanged = await tokenRequest(base, {
    grant_type: 'authorization_code',
    code: login.code,
    redirect_uri: REDIRECT,
    client_id: 'diff-web',
    code_verifier: VERIFIER,
  });
  const tokens = json(exchanged.text) ?? {};
  put('token.status', exchanged.status);
  put('token.content_type', exchanged.headers.get('content-type') ?? '');
  put('token.members', Object.keys(tokens).sort());
  put('token.token_type', tokens.token_type);
  put('token.expires_in', tokens.expires_in);
  put('token.scope', tokens.scope);
  put('token.access_token_format', shape(tokens.access_token));
  const accessClaims = jwtPayload(tokens.access_token);
  put('token.access_token_claims', accessClaims
    ? {
      names: Object.keys(accessClaims).sort(),
      iss: accessClaims.iss,
      aud: accessClaims.aud,
      sub: accessClaims.sub,
      client_id: accessClaims.client_id,
      scope: accessClaims.scope,
      typ: accessClaims.typ,
      window: accessClaims.exp - accessClaims.iat,
    }
    : undefined);
  const idClaims = jwtPayload(tokens.id_token);
  put('id_token.claims', idClaims
    ? {
      names: Object.keys(idClaims).sort(),
      iss: idClaims.iss,
      aud: idClaims.aud,
      sub: idClaims.sub,
      window: idClaims.exp - idClaims.iat,
      has_nonce: idClaims.nonce === 'diff-nonce',
      has_auth_time: typeof idClaims.auth_time === 'number',
      has_sid: typeof idClaims.sid === 'string',
      has_c_hash: typeof idClaims.c_hash === 'string',
      header: (() => {
        try {
          const header = JSON.parse(
            Buffer.from(tokens.id_token.split('.')[0], 'base64url').toString(),
          );
          // The raw `kid` is deployment key material and must not be compared;
          // compare the association (the header names a matching sig key in the
          // local JWKS) and the non-random algorithm/typ instead.
          return {
            alg: header.alg ?? null,
            typ: header.typ ?? null,
            kid_verified: kidVerified(jwksKeys, header),
          };
        } catch { return undefined; }
      })(),
    }
    : undefined);

  // ---- code reuse ----
  const reused = await tokenRequest(base, {
    grant_type: 'authorization_code',
    code: login.code,
    redirect_uri: REDIRECT,
    client_id: 'diff-web',
    code_verifier: VERIFIER,
  });
  put('code.reuse', { status: reused.status, error: json(reused.text)?.error ?? '' });

  // ---- wrong verifier ----
  const wrongJar = new Jar();
  const wrongLogin = await obtainCode(base, wrongJar, { extra: [['prompt', 'login']] });
  const wrong = await tokenRequest(base, {
    grant_type: 'authorization_code',
    code: wrongLogin.code,
    redirect_uri: REDIRECT,
    client_id: 'diff-web',
    code_verifier: 'wrong-verifier-wrong-verifier-wrong-verifier-00',
  });
  put('pkce.wrong_verifier', { status: wrong.status, error: json(wrong.text)?.error ?? '' });

  // ---- userinfo ----
  const access = tokens.access_token ?? '';
  const userinfo = await request(null, 'GET', `${base}/me`, {
    headers: { authorization: `Bearer ${access}` },
  });
  const userinfoBody = json(userinfo.text);
  put('userinfo.get', {
    status: userinfo.status,
    content_type: userinfo.headers.get('content-type') ?? '',
    sub: userinfoBody?.sub,
    names: userinfoBody ? Object.keys(userinfoBody).sort() : [],
  });
  const userinfoPost = await request(null, 'POST', `${base}/me`, {
    headers: { authorization: `Bearer ${access}` },
  });
  put('userinfo.post', { status: userinfoPost.status });
  const userinfoPostBody = await request(null, 'POST', `${base}/me`, {
    body: new URLSearchParams({ access_token: access }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  put('userinfo.post_body_token', {
    status: userinfoPostBody.status,
    sub: json(userinfoPostBody.text)?.sub,
  });
  const userinfoBoth = await request(null, 'POST', `${base}/me`, {
    body: new URLSearchParams({ access_token: access }).toString(),
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: `Bearer ${access}`,
    },
  });
  put('userinfo.post_two_mechanisms', {
    status: userinfoBoth.status,
    error: json(userinfoBoth.text)?.error ?? '',
  });
  const userinfoPreflight = await request(null, 'OPTIONS', `${base}/me`, {
    headers: {
      origin: redirectOrigin,
      'access-control-request-method': 'GET',
      'access-control-request-headers': 'authorization,dpop',
    },
  });
  put('userinfo.cors_preflight', corsObservation(userinfoPreflight, redirectOrigin));
  put('userinfo.cors_allowed', corsObservation(await request(null, 'GET', `${base}/me`, {
    headers: { authorization: `Bearer ${access}`, origin: redirectOrigin },
  }), redirectOrigin));
  put('userinfo.cors_denied', corsObservation(await request(null, 'GET', `${base}/me`, {
    headers: { authorization: `Bearer ${access}`, origin: 'https://evil.example' },
  }), 'https://evil.example'));
  put('userinfo.cors_null', corsObservation(await request(null, 'GET', `${base}/me`, {
    headers: { authorization: `Bearer ${access}`, origin: 'null' },
  }), 'null'));

  // ---- token endpoint client/CORS rules ----
  const tokenNoOrigin = await tokenRequest(base, { client_id: 'diff-web', grant_type: 'client_credentials' });
  put('token.client_credentials', {
    status: tokenNoOrigin.status,
    error: json(tokenNoOrigin.text)?.error ?? '',
  });
  put('cors.token_allowed_origin', corsObservation(await tokenRequest(
    base,
    { client_id: 'diff-web', grant_type: 'client_credentials' },
    { origin: redirectOrigin },
  ), redirectOrigin));
  put('cors.token_denied_origin', corsObservation(await tokenRequest(
    base,
    { client_id: 'diff-web', grant_type: 'client_credentials' },
    { origin: 'https://evil.example' },
  ), 'https://evil.example'));
  const tokenDeniedBody = json((await tokenRequest(
    base,
    { client_id: 'diff-web', grant_type: 'client_credentials' },
    { origin: 'https://evil.example' },
  )).text);
  put('cors.token_denied_error', {
    error: tokenDeniedBody?.error,
    description_mentions_client: (tokenDeniedBody?.error_description ?? '')
      .includes('not allowed for client: diff-web'),
  });

  // ---- refresh ----
  const refreshLogin = await obtainCode(base, new Jar(), {
    extra: [['prompt', 'login'], ['scope', 'openid profile offline_access']],
  });
  const refreshTokens = json((await tokenRequest(base, {
    grant_type: 'authorization_code',
    code: refreshLogin.code,
    redirect_uri: REDIRECT,
    client_id: 'diff-web',
    code_verifier: VERIFIER,
  })).text) ?? {};
  put('refresh.issued', typeof refreshTokens.refresh_token === 'string');
  if (refreshTokens.refresh_token) {
    const rotated = json((await tokenRequest(base, {
      grant_type: 'refresh_token',
      refresh_token: refreshTokens.refresh_token,
      client_id: 'diff-web',
    })).text) ?? {};
    put('refresh.rotated', {
      status: typeof rotated.refresh_token === 'string' ? 200 : 400,
      new_token_differs: rotated.refresh_token !== refreshTokens.refresh_token,
      expires_in: rotated.expires_in,
      scope: rotated.scope,
      has_id_token: typeof rotated.id_token === 'string',
      id_token_has_nonce: jwtPayload(rotated.id_token)?.nonce === 'diff-nonce',
    });
    const replay = json((await tokenRequest(base, {
      grant_type: 'refresh_token',
      refresh_token: refreshTokens.refresh_token,
      client_id: 'diff-web',
    })).text) ?? {};
    put('refresh.replay', { error: replay.error ?? '', status: replay.error ? 400 : 200 });
    const escalated = json((await tokenRequest(base, {
      grant_type: 'refresh_token',
      refresh_token: rotated.refresh_token,
      client_id: 'diff-web',
      scope: 'openid profile email',
    })).text) ?? {};
    put('refresh.escalation', { error: escalated.error ?? '' });
  }

  // ---- registration ----
  const registration = await request(null, 'POST', `${base}/reg`, {
    body: JSON.stringify({
      redirect_uris: ['http://127.0.0.1:8099/reg-cb'],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      'urn:example:client:tier': 'corporate',
      'urn:example:client:unlisted': 'dropped',
    }),
    headers: { 'content-type': 'application/json' },
  });
  const registrationBody = json(registration.text);
  put('registration.create', {
    status: registration.status,
    has_client_id: typeof registrationBody?.client_id === 'string',
    keeps_listed_metadata: registrationBody?.['urn:example:client:tier'] === 'corporate',
    drops_unlisted_metadata: registrationBody?.['urn:example:client:unlisted'] === undefined,
    has_registration_access_token:
      typeof registrationBody?.registration_access_token === 'string',
  });

  // ---- pairwise ----
  const pairwiseLogin = await obtainCode(base, new Jar(), {
    redirectUri: PAIRWISE_REDIRECT,
    extra: [['client_id', 'diff-pairwise']],
  });
  const pairwiseTokens = json((await tokenRequest(base, {
    grant_type: 'authorization_code',
    code: pairwiseLogin.code,
    redirect_uri: PAIRWISE_REDIRECT,
    client_id: 'diff-pairwise',
    code_verifier: VERIFIER,
  })).text) ?? {};
  const pairwiseId = jwtPayload(pairwiseTokens.id_token);
  const pairwiseUserinfo = json((await request(null, 'GET', `${base}/me`, {
    headers: { authorization: `Bearer ${pairwiseTokens.access_token ?? ''}` },
  })).text);
  put('pairwise.id_token_sub', {
    sub_is_derived: pairwiseId?.sub !== undefined && pairwiseId.sub !== 'diff-user',
    sub_matches_userinfo: pairwiseId?.sub === pairwiseUserinfo?.sub,
  });

  // ---- introspection and revocation ----
  // The harness client is public, so introspection must refuse it: compare that answer.
  const introspect = await request(null, 'POST', `${base}/token/introspection`, {
    body: new URLSearchParams({ token: access, client_id: 'diff-web' }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  const introspectBody = json(introspect.text);
  put('introspection.active_token', {
    status: introspect.status,
    active: introspectBody?.active,
    has_scope: typeof introspectBody?.scope === 'string',
    has_client_id: introspectBody?.client_id === 'diff-web',
    has_sub: introspectBody?.sub === 'diff-user',
  });
  const revokeUnknown = await request(null, 'POST', `${base}/token/revocation`, {
    body: new URLSearchParams({ token: 'unknown-token', client_id: 'diff-web' }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  put('revocation.unknown_token', { status: revokeUnknown.status });

  // ---- pushed authorization requests (RFC 9126) ----
  const par = await request(null, 'POST', `${base}/request`, {
    body: new URLSearchParams({
      client_id: 'diff-web',
      redirect_uri: REDIRECT,
      response_type: 'code',
      scope: 'openid profile',
      state: 'par-state',
      nonce: 'par-nonce',
      code_challenge: CHALLENGE,
      code_challenge_method: 'S256',
    }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  const parBody = json(par.text);
  put('par.push', {
    status: par.status,
    has_request_uri: typeof parBody?.request_uri === 'string',
    request_uri_is_urn: (parBody?.request_uri ?? '').startsWith('urn:ietf:params:oauth:request_uri:'),
    expires_in: typeof parBody?.expires_in === 'number',
  });
  const parReuse = await request(null, 'GET', `${base}/auth?client_id=diff-web&request_uri=${encodeURIComponent(parBody?.request_uri ?? '')}`);
  put('par.use_request_uri', { status: parReuse.status });

  // ---- device authorization (RFC 8628) ----
  const device = await request(null, 'POST', `${base}/device/auth`, {
    body: new URLSearchParams({ client_id: 'diff-web', scope: 'openid profile' }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  const deviceBody = json(device.text);
  put('device.authorize', {
    status: device.status,
    has_device_code: typeof deviceBody?.device_code === 'string',
    has_user_code: typeof deviceBody?.user_code === 'string',
    verification_uri: deviceBody?.verification_uri === undefined
      ? undefined
      : 'present',
    interval: deviceBody?.interval,
    expires_in: deviceBody?.expires_in,
  });
  const devicePending = await request(null, 'POST', `${base}/token`, {
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      device_code: deviceBody?.device_code ?? '',
      client_id: 'diff-web',
    }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  put('device.pending', { status: devicePending.status, error: json(devicePending.text)?.error ?? '' });

  // ---- CIBA (OpenID Client Initiated Backchannel Authentication) ----
  const ciba = await request(null, 'POST', `${base}/backchannel`, {
    body: new URLSearchParams({
      client_id: 'diff-web',
      scope: 'openid profile',
      login_hint: 'diff-user',
      binding_message: 'diff-42',
    }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  const cibaBody = json(ciba.text);
  // diff-web did not register the CIBA grant. Upstream's checkClientGrantType
  // refuses the backchannel endpoint, and D-047 aligns MoonOIDC with that, so
  // the refusal is now compared (not a per-deployment answer).
  put('ciba.unregistered_grant_refused', {
    status: ciba.status,
    has_auth_req_id: typeof cibaBody?.auth_req_id === 'string',
    error: cibaBody?.error ?? '',
  });
  const cibaPoll = await request(null, 'POST', `${base}/token`, {
    body: new URLSearchParams({
      grant_type: 'urn:openid:params:grant-type:ciba',
      auth_req_id: cibaBody?.auth_req_id ?? '',
      client_id: 'diff-web',
    }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  put('ciba.unregistered_grant_poll', {
    status: cibaPoll.status,
    error: json(cibaPoll.text)?.error ?? '',
  });

  // diff-ciba registered the CIBA grant: the success path must keep working.
  const cibaOk = await request(null, 'POST', `${base}/backchannel`, {
    body: new URLSearchParams({
      client_id: 'diff-ciba',
      scope: 'openid profile',
      login_hint: 'diff-user',
      binding_message: 'diff-ok',
    }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  const cibaOkBody = json(cibaOk.text);
  put('ciba.eligible_client', {
    status: cibaOk.status,
    has_auth_req_id: typeof cibaOkBody?.auth_req_id === 'string',
    error: cibaOkBody?.error ?? '',
  });
  const cibaOkPoll = await request(null, 'POST', `${base}/token`, {
    body: new URLSearchParams({
      grant_type: 'urn:openid:params:grant-type:ciba',
      auth_req_id: cibaOkBody?.auth_req_id ?? '',
      client_id: 'diff-ciba',
    }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  put('ciba.eligible_poll', {
    status: cibaOkPoll.status,
    error: json(cibaOkPoll.text)?.error ?? '',
  });

  // ---- token exchange (RFC 8693) ----
  const exchangeLogin = await obtainCode(base, new Jar());
  const exchangeTokens = json((await tokenRequest(base, {
    grant_type: 'authorization_code',
    code: exchangeLogin.code,
    redirect_uri: REDIRECT,
    client_id: 'diff-web',
    code_verifier: VERIFIER,
  })).text) ?? {};
  const exchange = await request(null, 'POST', `${base}/token`, {
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: exchangeTokens.access_token ?? '',
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      client_id: 'diff-web',
      scope: 'openid',
    }).toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  const exchangeBody = json(exchange.text);
  // Upstream v9.16.1 does not ship RFC 8693: token-exchange is shown only as a
  // `registerGrantType` example in its tests. Record what this deployment answers
  // instead of treating the two as comparable behaviour.
  put('token_exchange.deployment_support', {
    supported: exchange.status === 200,
    error: exchangeBody?.error ?? '',
    issued_token_type: exchangeBody?.issued_token_type,
    has_no_refresh: exchangeBody?.refresh_token === undefined,
  });

  // ---- dynamic registration management (RFC 7592) ----
  const registered = json((await request(null, 'POST', `${base}/reg`, {
    body: JSON.stringify({
      redirect_uris: ['http://127.0.0.1:8099/managed-cb'],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    }),
    headers: { 'content-type': 'application/json' },
  })).text);
  put('registration.issued_token', {
    has_client_id: typeof registered?.client_id === 'string',
    has_registration_access_token:
      typeof registered?.registration_access_token === 'string',
  });
  if (registered?.registration_access_token) {
    const read = await request(null, 'GET', `${base}/reg/${registered.client_id}`, {
      headers: { authorization: `Bearer ${registered.registration_access_token}` },
    });
    const readBody = json(read.text);
    put('registration.read', {
      status: read.status,
      client_id_matches: readBody?.client_id === registered.client_id,
      redirect_uris: readBody?.redirect_uris,
    });
    const unauth = await request(null, 'GET', `${base}/reg/${registered.client_id}`);
    put('registration.read_unauthenticated', {
      status: unauth.status,
      error: json(unauth.text)?.error ?? '',
    });
    const updated = await request(null, 'PUT', `${base}/reg/${registered.client_id}`, {
      // RFC 7592 §2.2: an update carries the client_id, which must match the
      // authenticated registration.
      body: JSON.stringify({
        client_id: registered.client_id,
        redirect_uris: ['http://127.0.0.1:8099/managed-cb'],
        grant_types: ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
        client_name: 'updated name',
      }),
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${registered.registration_access_token}`,
      },
    });
    const updatedBody = json(updated.text);
    put('registration.update', {
      status: updated.status,
      client_name: updatedBody?.client_name,
      rotated_token: updatedBody?.registration_access_token !== undefined,
    });
    // Upstream rotates the registration access token on update by default, so the
    // follow-up management calls use whatever the update response carried.
    const managementToken = updatedBody?.registration_access_token
      ?? registered.registration_access_token;
    const deleted = await request(null, 'DELETE', `${base}/reg/${registered.client_id}`, {
      headers: { authorization: `Bearer ${managementToken}` },
    });
    put('registration.delete', { status: deleted.status });
    const afterDelete = await request(null, 'GET', `${base}/reg/${registered.client_id}`, {
      headers: { authorization: `Bearer ${managementToken}` },
    });
    put('registration.read_after_delete', {
      status: afterDelete.status,
      error: json(afterDelete.text)?.error ?? '',
    });
  }

  // ---- JAR (RFC 9101 signed request object) ----
  // A public client has no signing key, so a signed request object must be refused.
  const jarUnsigned = await request(null, 'GET', `${base}/auth?${new URLSearchParams({
    client_id: 'diff-web',
    request: 'not-a-jwt',
  })}`);
  put('jar.malformed_request_object', {
    status: jarUnsigned.status,
    error: json(jarUnsigned.text)?.error ?? '',
  });

  // ---- DPoP ----
  const dpopBad = await request(null, 'POST', `${base}/token`, {
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: 'diff-web',
    }).toString(),
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      dpop: 'not-a-proof',
    },
  });
  put('dpop.malformed_proof', {
    status: dpopBad.status,
    error: json(dpopBad.text)?.error ?? '',
  });

  // ---- end_session ----
  const logoutJar = new Jar();
  const logoutLogin = await obtainCode(base, logoutJar, { extra: [['prompt', 'login']] });
  const logoutTokens = json((await tokenRequest(base, {
    grant_type: 'authorization_code',
    code: logoutLogin.code,
    redirect_uri: REDIRECT,
    client_id: 'diff-web',
    code_verifier: VERIFIER,
  })).text) ?? {};
  const endSession = new URL(`${base}/session/end`);
  endSession.searchParams.set('id_token_hint', logoutTokens.id_token ?? '');
  endSession.searchParams.set('post_logout_redirect_uri', LOGOUT_URI);
  endSession.searchParams.set('state', 'post-logout-state');
  const endPage = await request(logoutJar, 'GET', endSession.href);
  put('end_session.render', {
    status: endPage.status,
    renders_confirmation: /logout|confirm/i.test(endPage.text),
  });
  const xsrf = /name=['"]xsrf['"] value=['"]([^'"]+)['"]/i.exec(endPage.text)?.[1];
  put('end_session.has_xsrf', Boolean(xsrf));
  if (xsrf) {
    const confirmed = await request(logoutJar, 'POST', `${base}/session/end/confirm`, {
      body: new URLSearchParams({ xsrf, logout: 'yes' }).toString(),
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    });
    put('end_session.confirm', {
      status: confirmed.status,
      location: confirmed.location,
    });
  }

  return {
    schema: 'moonoidc.differential-observations/1',
    base,
    observations,
    notes,
  };
}

// Normalize a single recorded value for the report: `undefined` (an observation
// that did not apply) becomes an explicit `null` so it survives serialization.
function normalizeValue(value) {
  return value === undefined ? null : value;
}

// Recursively sort object keys so two observations that differ only in key
// insertion order still compare equal, while array order (which is meaningful
// for the observations) is preserved.
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = canonical(value[key]);
    return out;
  }
  return value;
}

function compare(left, right) {
  // The two servers run on different ports, so every observed URL embeds a
  // different issuer. Normalize both sides to the same placeholder before
  // comparing; otherwise the port alone would look like a divergence.
  const normalize = (value, base) => {
    if (value === undefined) return null;
    const stringified = JSON.stringify(value);
    const replaced = stringified.split(base).join('<issuer>');
    return canonical(JSON.parse(replaced));
  };
  const rows = [];
  const ids = [...new Set([...Object.keys(left.observations), ...Object.keys(right.observations)])].sort();
  for (const id of ids) {
    const a = normalize(left.observations[id], left.base);
    const b = normalize(right.observations[id], right.base);
    const same = JSON.stringify(a) === JSON.stringify(b);
    rows.push({ id, same, upstream: a, moonoidc: b });
  }
  return rows;
}

function selfTest() {
  const failures = [];
  const check = (name, cond) => {
    if (cond) console.log(`ok   ${name}`);
    else { console.log(`FAIL ${name}`); failures.push(name); }
  };
  const report = (observations, base = 'http://127.0.0.1:43202') => ({
    schema: 'moonoidc.differential-observations/1',
    base,
    observations,
    notes: [],
  });

  // Key order is normalized: the same members in a different order must not
  // look like a divergence.
  let rows = compare(
    report({ shape: { b: 1, a: 2 }, list: [1, 2, 3] }),
    report({ shape: { a: 2, b: 1 }, list: [1, 2, 3] }, 'http://127.0.0.1:43181'),
  );
  check('key order is normalized', rows.every((row) => row.same));

  // Array order is meaningful and must be reported as a difference.
  rows = compare(report({ list: [1, 2, 3] }), report({ list: [3, 2, 1] }));
  check('array order differences are reported', rows.some((row) => !row.same));

  // A missing observation on one side must be reported, never silently ignored.
  rows = compare(
    report({ present: 'yes', missing_on_right: 'x' }),
    report({ present: 'yes' }),
  );
  check(
    'a missing observation is reported',
    rows.some((row) => row.id === 'missing_on_right' && !row.same),
  );

  // `undefined` is normalized to `null` so it survives serialization.
  check('undefined normalizes to null', normalizeValue(undefined) === null);
  check('defined values are kept', normalizeValue('x') === 'x');

  // A kid that does not name a matching signing key is an association failure.
  const jwksKeys = [{ kid: 'k1', alg: 'RS256', use: 'sig' }];
  check(
    'kid association failure is visible',
    kidVerified(jwksKeys, { kid: 'other', alg: 'RS256' }) === false,
  );
  check(
    'kid association success is visible',
    kidVerified(jwksKeys, { kid: 'k1', alg: 'RS256' }) === true,
  );
  check(
    'kid with a mismatched use is not associated',
    kidVerified([{ kid: 'k1', alg: 'RS256', use: 'enc' }], { kid: 'k1', alg: 'RS256' }) === false,
  );

  if (failures.length > 0) {
    console.error(`self-test failed: ${failures.join(', ')}`);
    process.exitCode = 1;
  } else {
    console.log('self-test passed');
  }
}

if (argv[0] === '--self-test') {
  selfTest();
} else if (argv[0] === '--compare') {
  const [leftPath, rightPath] = argv.slice(1);
  const left = JSON.parse(await readFile(leftPath, 'utf8'));
  const right = JSON.parse(await readFile(rightPath, 'utf8'));
  const rows = compare(left, right);
  const differing = rows.filter((row) => !row.same);
  for (const row of differing) {
    console.log(`DIFF ${row.id}`);
    console.log(`  ${left.base}: ${JSON.stringify(row.upstream)}`);
    console.log(`  ${right.base}: ${JSON.stringify(row.moonoidc)}`);
  }
  console.log(`\n${rows.length - differing.length}/${rows.length} observations agree`);
  await writeFile(
    argOf('--out') ?? '_build/differential/compare.json',
    JSON.stringify({ rows, agreeing: rows.length - differing.length, total: rows.length }, null, 2),
  );
  process.exitCode = differing.length === 0 ? 0 : 1;
} else {
  const base = argOf('--base');
  if (!base) {
    console.error('usage: drive.mjs --base <url> --out <file> | --compare <a.json> <b.json>');
    process.exit(2);
  }
  const report = await observe(base.replace(/\/$/, ''));
  const out = argOf('--out') ?? `_build/differential/observations-${new URL(base).port}.json`;
  await writeFile(out, JSON.stringify(report, null, 2));
  console.log(`wrote ${out} (${Object.keys(report.observations).length} observations)`);
  if (report.notes.length) console.log(`notes: ${report.notes.join('; ')}`);
}
