# Behavioural divergences (upstream v9.16.1 vs MoonOIDC)

> 历史差异复核记录。当前验收范围已调整为可复现核心功能，完整对齐仍在后续计划；本表的旧 open/in-progress 状态可能已有后续实现，请以 [CURRENT_IMPLEMENTATION](../CURRENT_IMPLEMENTATION.md)、[ROADMAP](../ROADMAP.md) 和源码复现为准。旧阶段指令不覆盖当前交接。

Every entry here is an **observed** difference between the fixed upstream baseline
(`oidc-provider@9.16.1`, commit `6b5d64a4028a641e0f372bea4338394dc506cddc`) and MoonOIDC.
Each entry states how it was observed, a minimal reproduction, and the decision.
Entries are never deleted: a fixed divergence keeps its entry with `fixed` and the commit.

Status values: `open` (to fix), `in-progress`, `fixed`, `accepted` (deliberate, documented),
`blocked` (external condition).

| id | area | status | severity |
| --- | --- | --- | --- |
| D-001 | route paths | fixed | high |
| D-002 | artifact TTLs | fixed | high |
| D-003 | PKCE requirement policy | fixed | high |
| D-004 | response types `id_token`, `none` | fixed | high |
| D-005 | `/.well-known/oauth-authorization-server` | fixed | medium |
| D-006 | UserInfo POST | fixed | medium |
| D-007 | end_session confirm/success | fixed | medium |
| D-008 | feature toggles | fixed | high |
| D-012 | feature defaults (all-on vs opt-in) | in-progress | medium |
| D-009 | JWT introspection response profile | fixed | medium |
| D-010 | cookie names/attributes | fixed | medium |
| D-011 | dynamic TTL / per-client policy hooks | fixed | high |
| D-013 | HTTP POST methods (`enableHttpPostMethods`) | fixed | medium |
| D-014 | `responseTypes` default and configuration | fixed | high |
| D-015 | discovery metadata members | fixed | medium |
| D-016 | CORS on client endpoints, discovery and jwks | fixed | medium |
| D-017 | refresh token rotation policy and chain expiry | fixed | high |
| D-018 | extra client metadata properties and validator | fixed | medium |
| D-019 | `subjectTypes` and pairwise subject identifiers | fixed | high |
| D-020 | access token default format (JWT vs opaque) | in-progress | medium |
| D-021 | attestation client auth hooks and challenge secret | in-progress | medium |
| D-022 | client ID metadata document cache and allow hooks | in-progress | medium |
| D-023 | extraParams validator callbacks in JSON config | fixed | low |
| D-024 | host-owned network/keys/views and static model surfaces | open | medium |
| D-025 | flattened host-shaped interaction result | open | low |
| D-026 | authorization response status (302 vs 303) | fixed | medium |
| D-027 | refresh token issued unconditionally; `offline_access` kept unconditionally | fixed | high |
| D-028 | `auth_time` and `sid` were unconditional ID Token claims | fixed | high |
| D-029 | `client_credentials` demanded a confidential client | fixed | medium |
| D-030 | JOSE `typ` header on access and ID tokens | fixed | medium |
| D-031 | discovery published `check_session_iframe` and omitted upstream members | fixed | medium |
| D-032 | JSON error responses lacked the `charset` parameter | fixed | low |
| D-033 | device authorization echoed `interval`/`scope`, upstream echoes neither | fixed | medium |
| D-034 | introspection refused a public client instead of answering `active: false` | fixed | medium |
| D-035 | the interaction page is rendered instead of redirecting to `/interaction/:uid` | fixed | high |
| D-038 | `implicit` advertised only for a `token` response type | fixed | medium |
| D-039 | OID4VCI grants advertised by default | fixed | low |
| D-040 | token exchange built in rather than a custom grant | fixed | low |
| D-036 | a malformed request object is answered locally instead of through the client redirect | fixed | medium |
| D-041 | untrusted-client errors are JSON instead of an HTML page | fixed | medium |
| D-042 | JWKS key inventory differs (deployment keys) | accepted | low |
| D-043 | RAR `authorization_details_types_supported` differs | fixed | low |
| D-044 | encryption discovery members differ | open | low |
| D-045 | challenge endpoint does not issue c_nonce for openid4vci | fixed | medium |
| D-046 | unregistered `response_mode` answered `invalid_request` instead of `unsupported_response_mode` | fixed | low |
| D-047 | CIBA request and grant eligibility | fixed | high |
| D-048 | authorization POST content-type error rendering | fixed | low |

> **Scope review after 54d7480:** the user requires full functionality and behaviour parity.
> Historical “accepted” decisions below do not authorize omitted capabilities. The table
> above and [ACCEPTED-DIFF-REVIEW.md](ACCEPTED-DIFF-REVIEW.md) supersede those decisions.
> D-012/020/021/022 are being implemented; D-024/025/044 remain open. Only deployment
> key material (D-042) and configured RAR type names (D-043) remain accepted.
> D-023/039/040 have local fixes with regression tests; no claim of upstream-complete
> compatibility follows from these status changes.

---

## D-001 — Endpoint paths differ

- **Upstream** (`lib/helpers/defaults.js#routes`, `lib/helpers/initialize_app.js`): `/auth`,
  `/token`, `/me`, `/jwks`, `/reg`, `/token/revocation`, `/token/introspection`,
  `/session/end`, `/device/auth`, `/device`, `/backchannel`, `/request`, `/challenge`,
  `/credential`; all overridable through `configuration.routes`.
- **MoonOIDC** (`cmd/server/main.mbt`): fixed `/authorize`, `/token`, `/userinfo`, `/jwks`,
  `/register`, `/revoke`, `/introspect`, `/end_session`, `/device_authorization`, `/device`,
  `/bc-authorize`, `/par`, `/credential`; no way to remap them.
- **How observed**: route table read from both sources; the metadata documents above are
  emitted from these strings.
- **Reproduction**: `GET /auth?client_id=...` → 404 from MoonOIDC, 302 from upstream.
- **Fixed** in P1 slice 3: `routes.mbt` defines the fourteen endpoints with the upstream
  defaults; `Provider::new(routes~)` carries them; discovery metadata and the reference
  host's dispatch/audience checks read the same table; the configuration file accepts a
  `"routes"` object and refuses paths that do not start with `/`, carry a query, or collide.
- **Also done**: `config/demo.json` no longer pins the legacy paths; `scripts/*.py`,
  `cmd/demo-rp` and the README endpoint table/examples were moved to the upstream paths, so
  the default deployment now serves what upstream serves.

## D-002 — Artifact TTLs differ from the upstream defaults

| artifact | upstream (`defaults.js#ttl`) | MoonOIDC |
| --- | --- | --- |
| AccessToken | 3600 s | 600 s (`flow.mbt`) |
| AuthorizationCode | 60 s | 600 s (`flow.mbt`) |
| RefreshToken | 1 209 600 s (14 d) | 2 592 000 s (30 d, `flow.mbt#refresh_lifetime`) |
| IdToken | 3600 s | 600 s (same exp as the access token) |
| DeviceCode | 600 s | 600 s |
| BackchannelAuthenticationRequest | ≤600 s | 600 s (`ciba.mbt`) |

- **Reproduction**: token response `expires_in` was `600` in MoonOIDC; upstream returns `3600`
  for the same logical configuration.
- **Fixed** in P1 slice 2: `ttl.mbt` defines the eleven artifact lifetimes with the upstream
  defaults, `Provider::new(ttl~)` carries them, the engine reads them at every issue site
  (access/ID token, code, device, CIBA, interaction, refresh, session, client credentials,
  token exchange), and the configuration file accepts a `"ttl"` table. Tests that advance a
  test clock now read the TTL instead of hardcoding `600`/`1600`.

## D-003 — PKCE was always required

- **Upstream** (`defaults.js#pkce.required` → `pkceRequired`): required for public clients
  (`clientAuthMethod === 'none'`) and FAPI; optional otherwise.
- **MoonOIDC before the fix** (`authorization.mbt`): every `code`/hybrid request without
  `code_challenge` was `invalid_request`, confidential clients included.
- **Reproduction**: a confidential client's `authorization_code` request without
  `code_challenge` → MoonOIDC `invalid_request`, upstream proceeds.
- **Fixed** in P1 slice 1:
  - `Provider::new(pkce_required~ : ((Client) -> Bool)?)` with an upstream-shaped default
    (`Provider::requires_pkce`: public clients or FAPI);
  - a challenge that *is* present is still validated (S256, 43 chars, base64url) even when it
    was not required, and a `code_challenge_method` without a challenge is refused;
  - a code issued without a challenge is exchanged without a verifier (`flow.mbt#redeem`),
    so the token endpoint does not demand one retroactively;
  - the reference host reads `code_verifier` as optional.
- **Evidence**: `tests/differential/differential_test.mbt` — "pkce is required for public
  clients but not for confidential ones" and "a code issued without a challenge is exchanged
  without a verifier"; the whole suite stays green.

## D-004 — `id_token` and `none` response types are not implemented

- **Upstream**: `responseTypes` default `['code id_token', 'code', 'id_token', 'none']`
  (`defaults.js:3132`), so `id_token` (implicit) and `none` are handled.
- **MoonOIDC** (`authorization.mbt`): only `code` plus the three hybrid variants; anything
  else is `unsupported_response_type`.
- **Reproduction**: `/authorize?...&response_type=id_token` → `unsupported_response_type`
  (upstream issues tokens in the fragment).
- **Fixed** in the D-004/D-005 slice: `parse_response_type` accepts implicit `id_token` and a
  standalone `none` (combined `none` and bare `token` stay `unsupported_response_type`);
  PKCE applies only when `code` is requested; implicit keeps the nonce requirement and the
  fragment default; `authorization_response` issues a code only when asked and an implicit
  ID Token has no `c_hash`; `response_types_supported` advertises both.
- **Evidence**: `an id_token response type issues an ID Token and no code`,
  `a none response type issues nothing but state`,
  `response type validation and metadata match the new set`
  (`tests/differential/differential_test.mbt`).

## D-005 — `/.well-known/oauth-authorization-server` is missing

- **Upstream** mounts both discovery routes with the same handler
  (`initialize_app.js:180-186`).
- **MoonOIDC** serves only `/.well-known/openid-configuration`.
- **Reproduction**: `GET /.well-known/oauth-authorization-server` → 404.
- **Fixed**: the reference host serves both `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` from the same metadata document, as upstream does; `tests/differential/run.mbtx` checks the route.

## D-006 — UserInfo does not accept POST

- **Upstream** registers `GET` and `POST` plus CORS `OPTIONS` for `/me`
  (`initialize_app.js:168-172`).
- **MoonOIDC** (`cmd/server/main.mbt`): `GET` only.
- **Reproduction**: `POST /userinfo` with a bearer token → 404/405.
- **Fixed** in the D-006 slice: the reference host serves GET, POST and OPTIONS on
  `routes.userinfo()` while `features.userinfo()` is on. POST reads
  `application/x-www-form-urlencoded` parameters from the body (`scope`, `claims`,
  `access_token`), rejects an `access_token` supplied through both the Authorization
  header and the body as `invalid_request`, and follows upstream's bearer parser
  (case-insensitive scheme, repeated spaces, DPoP scheme/proof consistency, query
  tokens ignored by default). CORS follows upstream's `CORS.userinfo`:
  `Vary: Origin`, `Access-Control-Allow-Origin`, and
  `Access-Control-Expose-Headers: WWW-Authenticate` (plus `DPoP-Nonce` when nonce
  enforcement is on); preflight answers 204 with `Access-Control-Max-Age: 3600`,
  `Access-Control-Allow-Methods: GET,POST` and echoed request headers. The default
  clientBasedCORS rule allows an Origin matching one of the token client's redirect
  origins, refuses `null`, and answers `invalid_request` without ACAO otherwise.
- **Evidence**: `userinfo header parsing is case-insensitive and rejects malformed
  schemes`, `userinfo POST parameters carry an access token and reject duplicates`,
  `userinfo CORS follows the client's redirect origins and upstream profiles`
  (`cmd/server/main_wbtest.mbt`);
  `an access token names its owning client for host policy` (`flow_wbtest.mbt`);
  `userinfo.post_body_token`, `userinfo.post_two_mechanisms_rejected`,
  `userinfo.cors_preflight`, `userinfo.cors_allowed_origin`,
  `userinfo.cors_disallowed_origin`, `userinfo.cors_null_origin_rejected`
  (`tests/differential/run.mbtx`).

## D-007 — end_session has no confirm/success flow

- **Upstream**: `POST /session/end/confirm`, `GET /session/end/success`, and (with
  `enableHttpPostMethods`) `POST /session/end`.
- **MoonOIDC before the fix**: a single `GET /session/end` ended the session immediately.
- **Fixed** in the D-007 slice: `GET /session/end` validates `id_token_hint`/`client_id`/
  `post_logout_redirect_uri`, stores the logout details behind an XSRF secret and renders
  the confirmation page (or a self-submitting confirmation form when there is no browser
  session). `POST /session/end/confirm` checks the XSRF, ends the session(s) with
  `logout` truthy, sends back-channel logout tokens, clears the cookie and answers 303 to
  the registered `post_logout_redirect_uri` (forwarding `state`) or to the success route;
  without `logout` it keeps the browser session and forwards `client_id` to the success
  route. `GET /session/end/success` renders the post-logout page.
- **Evidence**: `logout confirm page posts the xsrf secret and offers both choices`,
  `logged-out logout request auto-submits the confirm form`,
  `logout success page names a client and escapes it`,
  `logout completion keeps state and forwards client_id only for single logout`,
  `logout parameter follows upstream truthiness` (`cmd/server/logout_wbtest.mbt`);
  `end_session.confirm_page`, `end_session.confirm_requires_xsrf`,
  `end_session.confirm_redirects_with_state`, `end_session.confirm_ends_session`,
  `end_session.logged_out_autosubmits`, `end_session.success_route`,
  `end_session.success_page`, `end_session.http_post_renders_confirm`,
  `end_session.http_post_confirm_redirects`, `end_session.partial_logout_keeps_session`
  (`tests/differential/run.mbtx`); `scripts/rp_flow_check.py` drives the confirmation form.
- **Still diverging**: per-session client authorizations are not tracked, so a confirmation
  without `logout=yes` keeps the session and notifies that client's back channel but does
  not revoke that client's grant; `proxy`/custom `logoutSource` and
  `postLogoutSuccessSource` hooks are not modelled.

## D-008 — Capabilities cannot be switched off

- **Upstream**: `features` map; disabling a feature removes routes and discovery members
  (e.g. `features.userinfo: { enabled: false }`).
- **MoonOIDC before the fix**: behaviour was implied by the implementation plus a few
  booleans; every endpoint was always mounted.
- **Reproduction**: there was no configuration that removed `/me` or its metadata.
- **Fixed**: `features.mbt` carries ten switches (userinfo, introspection, revocation,
  deviceFlow, ciba, pushedAuthorizationRequests, registration, registrationManagement,
  rpInitiatedLogout, backchannelLogout). `Provider::new(features~)` carries them, the config
  file accepts both upstream shapes (`"userinfo": false` and
  `"userinfo": {"enabled": false}`), the host unmounts disabled routes (falling through to
  404), discovery drops the endpoint members and the grant types that depend on them
  (`device_code`, `ciba`), and unknown names or `registrationManagement` without
  `registration` are refused.
- **Evidence**: `disabled features leave the discovery document and the grant list`
  (`tests/differential/differential_test.mbt`) and
  `feature switches can be disabled and shape the metadata` (`config_file_wbtest.mbt`).

## D-012 — Feature defaults are all-on, upstream's are opt-in

> **Current decision:** Local revision: supported feature defaults now follow v9.16.1; explicit all_enabled test/demo profiles preserve extension coverage. Added claimsParameter/clientCredentials/devInteractions/jwtResponseModes/requestObjects/resourceIndicators/RAR switches and opt-in tokenExchange. Full cross-feature semantics still need comparison; this entry remains in-progress.

- **Upstream** (`defaults.js#features`): most features default to `enabled: false` (ciba,
  introspection, revocation, deviceFlow, registration, registrationManagement, encryption,
  fapi, ...); only a few default on (userinfo, dPoP, rpInitiatedLogout, PAR,
  resourceIndicators, devInteractions).
- **MoonOIDC**: every feature it implements defaults to on, so a deployment that writes no
  `features` table behaves like this project always did. Disabling is one config key per
  feature (D-008).
- **Decision**: accepted for now, recorded explicitly: existing tests, demo config,
  scripts and the README describe a deployment with these features on, and silently
  turning them off by default would break every existing integration. A deployment can
  opt into upstream's exact defaults with a `features` table. If exact default parity is
  required later this entry is the switch to flip.

## D-009 — JWT introspection response profile is not measured against upstream

- **Upstream** (`features.jwtIntrospection`, `lib/actions/introspection.js`): the answer is a
  signed JWT with its own media type (`application/token-introspection+jwt`, protected
  header `typ=token-introspection+jwt`), `iss`/`aud`/`iat` beside the RFC 7662 object in
  `token_introspection`, and optional encryption to the client's key. The JWT is only
  returned when the request negotiates the JWT media type with `Accept`; a client that
  requires encryption is refused without it.
- **MoonOIDC before the fix** (`introspection.mbt`, `cmd/server/main.mbt`): the same object
  signed by the host signer, served as `application/jwt`; `typ`, outer claims, Accept
  negotiation and encryption were not modelled.
- **Fixed** in the D-009 slice: `IntrospectionResponse` is produced by
  `AuthorizationServer::introspect_response(token, client_id, accept_jwt~)`, which wraps the
  RFC 7662 object in `token_introspection` with `iss`/`aud`/`iat`, signs through a dedicated
  introspection signer (`set_introspection_signer` gives the host the
  `token-introspection+jwt` typ), and encrypts with RSA-OAEP/RSA-OAEP-256 + the A256GCM/CBC
  family when `introspection_encrypted_response_alg` is registered. The host negotiates the
  `application/token-introspection+jwt` media type from `Accept` and serves that Content-Type.
- **Evidence**: `a client that asked for signed introspection gets a JWT`,
  `introspection is JSON unless the request negotiates the JWT media type`,
  `a client requiring encrypted introspection is refused without the JWT Accept`,
  `introspection encryption metadata is validated and registered` (`s43_wbtest.mbt`,
  `s46_wbtest.mbt`); `introspection JWT content negotiation recognizes the RFC 9701 media
  type` (`cmd/server/main_wbtest.mbt`).
- **Still diverging**: HS256 signing based on the client secret is not supported (client
  secrets are stored as PBKDF2 records, not raw bytes); the reference server has still not
  been executed in this environment, so this is source-derived rather than a recorded
  differential run.

## D-010 — Session cookie names and attributes

- **Upstream**: cookie names derive from `cookieName('session')` (`_session`,
  `_session.sig` by default), with `cookies.long.key`/`short.key` rotation secrets.
- **MoonOIDC** (`cmd/server/main.mbt` before the fix): a single `moon_oidc` cookie with
  hardcoded attributes.
- **Fixed** in the cookies slice: `cookies.mbt` carries `Cookies` with the upstream
  default names (`_session`, `_interaction`, `_interaction_resume`) and separate long/short
  `httpOnly`/`sameSite` options; `Provider::new(cookies~)`, `Provider::cookies()` and
  `Provider::cookie_name(kind)` expose them, and the configuration file accepts a `cookies`
  object with `names`/`long`/`short` (invalid names, invalid SameSite values and
  signed-cookie `keys` are refused). The host issues and clears the session cookie with
  the configured name and attributes.
- **Evidence**: `cookies configuration names the session cookie and its attributes`,
  `invalid cookie configuration is refused` (`s48_wbtest.mbt`).
- **Still diverging**: signed cookies (`_session.sig`) and long/short rotation secrets are
  not modelled (session state stays server-side and the cookie only names it); `domain`
  and `path` cookie options are not accepted.

## D-011 — No dynamic TTL or per-client policy hooks

- **Upstream**: `ttl`, `pkce.required`, `rotateRefreshToken`, `extraClientMetadata.validator`
  and `interactions.policy` are all callbacks.
- **MoonOIDC**: `ttl` is now a typed `Ttl` table with upstream defaults and per-artifact
  overrides (config file `ttl`); `pkce_required` is an injectable `(Client) -> Bool`
  policy; `interaction_checks` and `registration_rules` are injectable arrays. The
  remaining callback ports still missing are per-artifact dynamic TTL callbacks (TTL as a
  function of the request/context) and a structured `interactions.policy` object.
- **Progress in this slice**: `conformIdTokenClaims`,
  `allowOmittingSingleRegisteredRedirectUri` and `acceptQueryParamAccessTokens` are now
  configuration members with upstream defaults and config-file keys; `rotateRefreshToken`
  is now an injectable policy with the upstream default (D-017).
- **Progress in D-018**: `extraClientMetadata` properties and validator are now a
  configuration surface (`ExtraClientMetadata`) applied to configured, registered and
  updated clients; see D-018.
- **Progress in D-019**: `subjectTypes` and `pairwiseIdentifier` are now configuration
  members (`subject_types`, `pairwise_identifier~: PairwiseIdentifier?`) with the
  upstream `public` default, and pairwise clients derive per-sector identifiers; see
  D-019.
- **Fixed (dynamic TTL and structured policy)**: the two remaining callback ports are in.
  - `Provider::new(ttl_callback~)` receives the artifact name and the table in effect and
    answers the lifetime to use; `Provider::ttl_for` applies it and every issue site in the
    engine reads the lifetime through `AuthorizationServer::ttl_of(artifact)`, so a
    deployment can make one artifact's lifetime depend on the request. A non-positive
    answer is ignored rather than minting an already-expired artifact.
  - `interaction.mbt` adds `InteractionPrompt` (name, requestable, checks) and
    `evaluate_policy`, the upstream `Prompt`/`Check` shape; `default_interaction_policy()`
    groups the default checks into upstream's `login` and `consent` prompts, and
    `AuthorizationServer::set_interaction_policy` installs a deployment's own prompts. The
    first failing prompt decides the OAuth error, so a custom prompt reports its own error
    (`interaction_required` for an unknown name) under `prompt=none`.
- **Evidence**: `ttl_wbtest.mbt` (a callback replaces one artifact, the table value is kept
  when it declines, a non-positive answer is ignored) and `s67_wbtest.mbt` (default policy
  grouping, a failing prompt's error, a deployment prompt's own error under `prompt=none`,
  installing a policy replaces the flat checks it groups). The suite is 388/388.
- **Decision**: introduce the remaining callback ports so the engine stops hardcoding
  decisions that upstream leaves to the deployment.

## D-013 — `enableHttpPostMethods` was missing, so `/auth` and `/session/end` had no POST

- **Upstream** (`defaults.js#enableHttpPostMethods` default `false`,
  `initialize_app.js:161-163,226-230`, `configuration.js#checkPostMethods`): when the flag
  is on, POST is mounted on `routes.authorization` and `routes.end_session`. Those
  handlers read parameters from an `application/x-www-form-urlencoded` body only (the
  query string is not merged; any other present content type is `invalid_request`);
  without a content type the body yields no parameters. Enabling the flag without
  `cookies.long.sameSite === 'none'` is refused at configuration time.
- **MoonOIDC before the fix**: `/auth` and `/session/end` answered GET only and there was
  no configuration switch.
- **Fixed** in the D-013 slice: `Provider::enable_http_post_methods` (default false) and
  the `enable_http_post_methods` configuration key; `Provider::new` refuses the flag unless
  the long cookie is `SameSite=None`; the host connects POST on both endpoints when the
  flag is on and parses bodies through `post_form_parameters`, matching upstream's
  `selective_body` (present content type must be form-urlencoded, absent content type
  means an empty parameter set, empty body parses as an empty form).
- **Evidence**: `enableHttpPostMethods stays off by default and requires SameSite none`
  (`s49_wbtest.mbt`); `parse_form accepts repeated resource parameters only`
  (`cmd/server/main_wbtest.mbt`, includes an empty body);
  `authorization.http_post_body`, `authorization.http_post_ignores_query`,
  `authorization.http_post_content_type`, `end_session.http_post_renders_confirm`,
  `end_session.http_post_confirm_redirects` (`tests/differential/run.mbtx`).
- **Also done**: the host body cap now follows upstream `selective_body.js` `LIMIT`
  (56 KiB; it was 8 KiB), covered by `parse_form applies the upstream 56 KiB body cap`
  (`cmd/server/main_wbtest.mbt`).

## D-014 — Supported response types were fixed in code and included the implicit-token hybrids

- **Upstream** (`defaults.js#responseTypes`, `configuration.js#checkResponseTypes`,
  `lib/actions/discovery.js`, `lib/actions/authorization/response_parameters.js#checkResponseType`,
  `configuration.js#collectGrantTypes`): `responseTypes` defaults to
  `['code id_token', 'code', 'id_token', 'none']` — RFC 9700 keeps response types that
  hand an access token out of the authorization endpoint off unless configured. Each value
  is canonicalized (parts deduplicated and ordered `code`, `id_token`, `token`) and
  validated: an unknown component, `none` combined with anything, or a bare `token` fails
  configuration. The configured set is published as `response_types_supported`, drives
  the advertised grants (`implicit` only when a configured response type contains
  `token`, `authorization_code` only when one contains `code`), and an authorization
  request outside it is `unsupported_response_type`. Client metadata `response_types` is
  a subset of the configured set, and a request outside the client's own list is
  `invalid_request` (`requested response_type is not allowed for this client`).
- **MoonOIDC before the fix**: `response_types_supported` was hardcoded to all six
  values including `code token` and `code id_token token`; there was no configuration, so
  a deployment could not switch the implicit-token hybrids off; client metadata
  `response_types` was validated at registration but dropped on restore and never
  enforced at authorize.
- **Fixed** in the D-014 slice: `Provider::new(response_types~)` (default
  `default_response_types()`), the `response_types` configuration key, per-client
  `response_types` in the configuration file and client metadata;
  `Provider::response_types()`; `canonical_response_types` implements
  `checkResponseTypes`; `metadata()` publishes the configured set and derives `implicit`
  and `authorization_code` from it; `validate_authorization_params` refuses an
  unconfigured response type with `unsupported_response_type` and a client-scoped one
  with `invalid_request`; `parse_client_registration` canonicalizes and validates against
  the deployment's set, and store/restore keep the client's list.
- **Evidence**: `response_types default to the upstream set and are validated`,
  `response_types drive discovery, the grant list and the authorize check`,
  `a client may only request response types it and the deployment allow`,
  `registration normalizes response_types against the supported set`,
  `the configuration file reads response_types and per-client subsets`
  (`s50_wbtest.mbt`); `response type validation and metadata match the new set`,
  `an implicit-token response type works once the deployment configures it`
  (`tests/differential/differential_test.mbt`); `discovery.response_types_default`,
  `authorization.response_type_not_configured` (`tests/differential/run.mbtx`).
- **Still diverging**: dynamic registration still lists only the code, refresh,
  client-credentials and device grants in `grant_types`, so a dynamic client cannot
  register the `implicit` grant that a configured token response type implies.

## D-015 — Discovery metadata members differed from upstream `discovery.js`

- **Upstream** (`lib/actions/discovery.js`): for the implemented features enabled, the
  document carries `claims_parameter_supported` (from `features.claimsParameter`),
  `authorization_response_iss_parameter_supported: true`, `request_parameter_supported: true`
  and `request_uri_parameter_supported: false`; it emits
  `backchannel_logout_supported: true` and `backchannel_logout_session_supported: true`
  only while `features.backchannelLogout` is on; `require_pushed_authorization_requests`
  only when PAR is enabled and required; and it never emits
  `revocation_endpoint_auth_methods_supported` or
  `introspection_endpoint_auth_methods_supported`. The base `response_modes_supported`
  order is `['form_post', 'fragment', 'query']` before the `web_message` and `.jwt`
  aliases. `token_endpoint_auth_signing_alg_values_supported` is filtered by the JWT
  client authentication methods actually configured (HS algorithms only for
  `client_secret_jwt`, asymmetric only for `private_key_jwt`, and the member is omitted
  when neither is in use; `configuration.js#checkClientAuthMethods`).
- **MoonOIDC before the fix** (`config.mbt#Provider::metadata`):
  `request_uri_parameter_supported` was `true`; `claims_parameter_supported` and
  `authorization_response_iss_parameter_supported` were absent;
  `require_pushed_authorization_requests: false` was always emitted; the revocation and
  introspection endpoint auth-method members were emitted; the `backchannel_logout_*`
  metadata was absent and the `backchannelLogout` switch gated neither discovery nor
  `AuthorizationServer::logout_token`; `response_modes_supported` started with `query`;
  and `token_endpoint_auth_signing_alg_values_supported` listed both HS256 and RS256
  whenever either JWT method was configured.
- **Fixed** in the D-015 slice: `Provider::metadata()` follows
  `lib/actions/discovery.js` member-for-member on those points; the `backchannelLogout`
  switch now also removes the logout metadata, makes `logout_token` return
  `invalid_request`, and stops the host from delivering back-channel logout tokens;
  `token_endpoint_auth_signing_alg_values_supported` follows
  `configuration.js#checkClientAuthMethods` per method in use.
- **Evidence**: `metadata reports configured issuer scopes and only supported grants`,
  `metadata lists only the signing algorithms of the JWT auth methods in use`
  (`provider_wbtest.mbt`, `client_auth_wbtest.mbt`);
  `discovery publishes upstream boolean and endpoint-auth members`,
  `disabled backchannel logout leaves discovery and refuses logout tokens`
  (`s51_wbtest.mbt`); `discovery.claims_and_iss_metadata`,
  `discovery.request_uri_parameter_supported_false`,
  `discovery.backchannel_logout_members`, `discovery.no_unsupported_members`,
  `discovery.response_modes_order` (`tests/differential/run.mbtx`).
- **Still diverging**: `backchannel_user_code_parameter_supported` and
  `backchannel_authentication_request_signing_alg_values_supported` are not published
  because this CIBA endpoint supports neither `user_code` nor signed request objects;
  `authorization_details_types_supported` is absent because only the fixed
  `openid_credential` type is accepted; `claims_supported` and `scopes_supported` are
  derived from what MoonOIDC can actually release and serve rather than upstream's full
  `claims`/`scopes` configuration; `check_session_iframe` is an extra member for the
  Session Management 1.0 support upstream v9.16.1 does not implement.

---

## D-016 — CORS was only implemented on UserInfo

- **Upstream** (`lib/shared/cors.js`, `lib/helpers/initialize_app.js`): a shared CORS
  middleware wraps every CORS-enabled route. Non-preflight requests get `Vary: Origin`,
  `Access-Control-Allow-Origin` echoing `Origin` (or `*` without one) and the profile's
  `Access-Control-Expose-Headers`; preflights (`OPTIONS` with
  `Access-Control-Request-Method`) answer 204 with `Access-Control-Max-Age: 3600`, the
  profile's allowed methods and the requested header list echoed back. The profiles are
  `open` (discovery, JWKS, credential issuer: GET, no exposed headers), `client`
  (revocation, introspection, device authorization: POST, `WWW-Authenticate` exposed),
  `clientWithDPoP` (token, PAR: POST, `DPoP-Nonce` when nonce enforcement is on plus
  `WWW-Authenticate`), `credential` and `userinfo`. Client-based profiles check
  `clientBasedCORS` as soon as a client is assigned: an Origin that is not one of the
  client's redirect origins (`null` included) removes `Access-Control-Allow-Origin` and
  fails with `invalid_request` (`origin <origin> not allowed for client: <client_id>`),
  while errors before client assignment keep the CORS headers.
- **MoonOIDC before the fix** (`cmd/server/main.mbt`): only `/me` had CORS. Discovery,
  JWKS, token, PAR, revocation, introspection, device authorization and credential
  answered without CORS headers and without `OPTIONS` preflights.
- **Fixed** in the D-016 slice: the host computes the route's profile from the same
  feature switches and route table that mount the endpoint, answers preflights, and
  attaches the profile's headers to every JSON/JWT answer (including error responses).
  The client-based check runs after client authentication on PAR, revocation,
  introspection and device authorization, before any grant runs on the token endpoint
  (`Provider::authenticate_client(remember=false)` learns the client without consuming
  a JWT assertion id), and from the access token's client on the credential endpoint.
- **Evidence**: `CORS profiles follow upstream's endpoint table`,
  `CORS response and preflight headers follow upstream profiles`,
  `token CORS check is read-only and follows the client's redirect origins`
  (`cmd/server/main_wbtest.mbt`); `cors.discovery_open`, `cors.discovery_preflight`,
  `cors.jwks_open`, `cors.jwks_preflight`, `cors.token_preflight`,
  `cors.par_preflight`, `cors.revocation_preflight`, `cors.introspection_preflight`,
  `cors.device_preflight`, `cors.credential_preflight`, `cors.token_error_open`,
  `cors.token_allowed_origin`, `cors.token_disallowed_origin_closed`,
  `cors.revocation_disallowed_origin_closed`,
  `cors.introspection_disallowed_origin_closed` (`tests/differential/run.mbtx`,
  expectations transcribed from `lib/shared/cors.js`, `test/cors/cors.test.js` and
  `test/cors/cors_parity.test.js`).
- **Still diverging**: `clientBasedCORS` is the fixed default rule and cannot be
  replaced by a deployment callback, and an application-supplied CORS middleware
  (`provider.use(cors(...))`, `test/cors/custom_cors.test.js`) is not modelled. The
  attestation challenge header is absent because the attestation feature is not
  implemented. The reference server cannot run in this environment, so these checks
  remain source-derived.

---

## D-017 — Refresh tokens rotated unconditionally

- **Upstream** (`defaults.js#rotateRefreshToken` at 536-554,
  `lib/actions/grants/refresh_token.js` at 133-170, `defaults.js#RefreshTokenTTL` at
  392-408): rotation is a deployment policy (a boolean or a callback). The default policy
  rotates public, sender-unconstrained tokens on every use, stops rotating a chain once
  it is older than one year (`365.25` days) and otherwise rotates only when the presented
  token has passed 70% of its lifetime (`ttlPercentagePassed`). When the policy declines,
  the presented token is neither consumed nor replaced and the response repeats its
  value. Rotating preserves the expiry for public web clients and for chains older than
  a year, so rotation does not extend those chains.
- **MoonOIDC before the fix** (`flow.mbt#AuthorizationServer::refresh`): every refresh
  spent the presented token and issued a replacement with a fresh 14-day expiry,
  whatever the client or the deployment asked for.
- **Reproduction**: a confidential client's fresh refresh token exchanged at the token
  endpoint returned a different `refresh_token`; upstream's default policy returns the
  same value until 70% of its lifetime has passed.
- **Fixed** in the D-017 slice: `refresh_rotation.mbt` carries `RefreshTokenFacts`
  (`total_lifetime`, `ttl_percentage_passed`) and `default_rotate_refresh_token`;
  `Provider::new(rotate_refresh_token~)` takes an optional
  `(RefreshTokenFacts) -> Bool` policy and the configuration file accepts a boolean
  `rotate_refresh_token`; `RefreshGrant` records `issued_at`, `initial_issued_at` and
  `rotations` (older snapshots restore with the chain started one lifetime before
  expiry); `AuthorizationServer::refresh` asks the policy, keeps the presented token
  when it declines, and applies upstream's default `ttl.RefreshToken` rules when it
  rotates.
- **Evidence**: `refresh token facts match upstream policy arithmetic`,
  `default rotation policy rotates public clients and keeps confidential tokens until 70%`,
  `a rotated public refresh token keeps the expiry the chain started with`,
  `a configured rotate_refresh_token callback replaces the default policy`,
  `a rotate_refresh_token policy that declines never spends the token`,
  `the configuration file reads rotate_refresh_token` (`s52_wbtest.mbt`);
  `confidential refresh tokens rotate only once 70% of their lifetime passed`,
  `public refresh rotation keeps the chain expiry upstream's ttl preserves`
  (`tests/differential/differential_test.mbt`, transcribed from `defaults.js` and
  `lib/actions/grants/refresh_token.js`).
- **Still diverging**: `application_type` (web/native) is now modelled client metadata,
  but the refresh expiry-preservation rule still treats every public client as `web`; the
  reference server has not been executed in this environment, so these checks remain
  source-derived.

---

## D-018 — Extra client metadata properties and the deployment validator were missing

- **Upstream** (`defaults.js#extraClientMetadata` at 3307-3344,
  `client_schema.js#processCustomMetadata` at 704-712, `#assign` at 250-267 and
  `#ensureStripUnrecognized` at 727-734): `extraClientMetadata.properties` lists
  deployment-defined client metadata names that registration and configuration may carry
  verbatim; `extraClientMetadata.validator(ctx, key, value, metadata)` runs once per
  listed property (whether or not the client sent it, with `ctx` only for registration
  and update requests), may assign defaults or mutate the metadata, and refuses the
  client by throwing (`InvalidClientMetadata`); any metadata name that is neither
  recognised nor listed is stripped.
- **MoonOIDC before the fix**: client metadata was a fixed set of typed fields; a custom
  property on a registration or a configured client was silently dropped and there was
  no validator hook.
- **Reproduction**: a registration carrying `"urn:example:client:tier": "corporate"` got a
  201 response without that member, and no configuration could make it accepted.
- **Fixed** in the D-018 slice: `extra_client_metadata.mbt` defines
  `ExtraClientMetadata` (`properties` + `validator`), `ExtraClientMetadata::new`,
  `ClientMetadataSource` (`Configured`/`Registration`/`Update`) and
  `ClientMetadataValidator`; `Client::extra_metadata` carries the listed properties;
  `Provider::new(extra_client_metadata~)` validates the property names, runs the
  validator over every configured client with source `Configured`, strips unlisted
  properties and returns `ConfigError::InvalidClientMetadata` on refusal;
  `parse_client_registration(extra_client_metadata~, source~)` keeps the recognised
  metadata and listed properties, runs the validator once per listed property (a
  refusal is the registration error), lets its mutations of the metadata map feed the
  parser and the registration response, and echoes the properties in the response;
  `client_entry`/`client_restore` keep them across the dynamic client store round trip;
  the configuration file accepts `"extra_client_metadata": {"properties": [...]}` and
  per-client listed properties; the host passes `provider.extra_client_metadata()` to
  both `/reg` POST and PUT with the matching source.
- **Evidence**: `extra client metadata keeps listed properties and drops the rest`,
  `extra client metadata validator assigns defaults and can refuse a client`,
  `extra client metadata visits every listed property once per request`,
  `the validator sees modelled metadata and listed properties only`,
  `configured clients go through the extra metadata validator`,
  `registered clients keep extra metadata through the store round trip`,
  `the configuration file reads extra_client_metadata and keeps listed client properties`
  (`s53_wbtest.mbt`); `extraClientMetadata keeps listed properties from configuration
  and registration` (`tests/differential/differential_test.mbt`);
  `registration.extra_client_metadata` (`tests/differential/run.mbtx`).
- **Still diverging**: the configuration file can name properties only — the validator
  is code (like `pkce_required`), since JSON has no functions; the metadata map the
  validator sees contains the RFC 7591 names this implementation models plus the listed
  properties rather than every upstream `RECOGNIZED_METADATA` member; for a configured
  client a validator mutation of recognised metadata is not re-applied to the already
  built `Client` (only the listed properties are taken back). The reference server has
  not been executed in this environment, so these checks remain source-derived.

---

## D-019 — `subjectTypes` and pairwise subject identifiers were missing

- **Upstream** (`defaults.js#subjectTypes` at 3204, `#pairwiseIdentifier` at 3207-3223,
  `configuration.js#checkSubjectTypes` at 682-692, `client_schema.js` at 51-53, 187,
  191-197 and 460-487, `helpers/sector_identifier.js`, `helpers/claims.js` at 92-94,
  `actions/introspection.js` at 154-158, `models/formats/jwt.js` at 109-112 and
  `helpers/interaction_policy/prompts/login.js` at 65-100): `subjectTypes` defaults to
  `['public']`, accepts non-empty sets drawn from `public`/`pairwise`, and when only
  `pairwise` is configured a client's default `subject_type` becomes `pairwise`. A
  pairwise client's subject identifier is derived per sector: a `sector_identifier_uri`
  names the sector host (for any client), otherwise a pairwise client's first redirect
  URI host is used when it has response types, or its `jwks_uri` host for device/CIBA
  grants; no derivable sector is invalid client metadata. Pairwise clients with multiple
  redirect hosts, or with device/CIBA grants, need a sector document, and those backend
  grants must authenticate with `private_key_jwt` or `self_signed_tls_client_auth`.
  `pairwiseIdentifier(ctx, accountId, client)` supplies the identifier used in ID
  Tokens, UserInfo, introspection, structured Access Tokens, logout tokens and the
  login prompt's `id_token_hint`/`claims` checks.
- **MoonOIDC before the fix**: discovery always advertised
  `subject_types_supported: ["public"]`; `Client` had no `subject_type`,
  `sector_identifier_uri` or `sector_identifier`; every client-facing `sub` was the raw
  account identifier; registration rejected `subject_type` as an unrecognised metadata
  name (it was stripped), and pairwise identifiers/sector derivation were absent.
- **Reproduction**: `GET /.well-known/openid-configuration` returned
  `subject_types_supported: ["public"]` and could not be configured otherwise; a
  pairwise client received the account `sub` in its ID Token and UserInfo.
- **Fixed** in the D-019 slice: `Provider::new(subject_types~, pairwise_identifier~)`
  validates the subject types, stores them, publishes `subject_types_supported`, and
  refuses a pairwise client unless an identifier implementation is supplied; `Client`
  carries `subject_type`, `sector_identifier_uri` and the derived
  `sector_identifier`; `Provider::subject_identifier(client, subject)` produces the
  pairwise identifier, and the engine uses it for every client-facing `sub` (ID Token
  at authorization, token endpoint and refresh, access token JWT, UserInfo,
  introspection, back-channel logout, device/CIBA ID Tokens and issued credentials);
  `parse_client_registration(subject_types~)` parses and validates `subject_type`,
  keeps `sector_identifier_uri`, derives the sector, enforces the multi-host and
  device/CIBA rules, validates the sector document's `jwks_uri` member for backend
  grants, echoes `subject_type`/`sector_identifier_uri` in metadata, and persists the
  new fields across the dynamic client store round trip; the configuration file
  accepts `"subject_types"`, per-client `"subject_type"`/`"sector_identifier_uri"`, and
  `"pairwise_identifier": {"salt": "..."}` (SHA-256 hex of sector + account id + salt,
  matching upstream's test configuration); extraClientMetadata sees `subject_type` and
  `sector_identifier_uri` as recognised metadata.
- **Evidence**: `subjectTypes defaults to public and validates its members`,
  `pairwise sector identifiers derive from the URI or redirect host`,
  `pairwise clients see their pairwise sub in every client-facing artifact`,
  `registration parses subject_type and validates pairwise clients`,
  `the configuration file reads subject_types and a salted pairwise identifier`
  (`s54_wbtest.mbt`); `subjectTypes pairwise derives and applies per-sector
  identifiers` (`tests/differential/differential_test.mbt`); `pairwise.id_token_sub`,
  `pairwise.userinfo_sub`, `registration.subject_type` (`tests/differential/run.mbtx`).
- **Still diverging**: the JSON configuration file cannot carry a function, so it uses
  a salted SHA-256 derivation under `pairwise_identifier.salt` while library deployments
  supply `PairwiseIdentifier`; configured client `grant_types` are modelled, but the
  device/CIBA-specific pairwise restrictions are only enforced for dynamic registration; the
  host's no-session RP-initiated logout fallback passes an `id_token_hint` subject to
  back-channel logout, which for a pairwise hint means the already-derived value is not
  mapped back; interaction login-prompt `id_token_hint`/claims-subject checks are not
  modelled in this implementation; the reference server could not be run in this
  environment, so these checks remain source-derived.

## D-020 — Access tokens default to JWT instead of opaque

> **Current decision:** Local revision: Formats::default now selects opaque; tests and demo deployments requesting JWT do so explicitly. Per-resource format selection and customizers remain open.

- **Upstream** (`lib/models/formats/index.js`, `lib/models/formats/opaque.js`): an Access
  Token without a resource-server `accessTokenFormat` is opaque (`token.resourceServer?.accessTokenFormat ?? 'opaque'`).
- **MoonOIDC**: `Provider::new(formats~)` / configuration `formats.accessToken` supports
  both `jwt` (the existing default, with `iss`/`sub`/`aud`/`scope`/`client_id`/`exp`/`jti`
  claims) and `opaque` (random string sized by `formats.bitsOfOpaqueRandomness`, default
  256 bits, stored server-side). Both work across UserInfo, introspection, refresh,
  revocation, token exchange and persistence.
- **Decision**: keep JWT as the default because existing deployments, tests and the
  pairwise-subject JWT claims contract rely on it; a deployment can opt into upstream's
  opaque default with `"formats": {"accessToken": "opaque"}`. Upstream's per-resource
  server format and `formats.customizers` remain unimplemented.

---

## D-021 — Attestation client auth uses registered client keys and a local challenge secret

> **Current decision:** Local revision: Provider::new accepts attestation_key_resolver, attestation_validator and a shared 32-byte challenge_secret; JSON uses base64url challengeSecret. Attestation challenge error responses carry a fresh challenge header. Complete algorithm and request-context mapping is still open.

- **Upstream** (`lib/shared/attest_client_auth.js`, `lib/shared/client_auth.js`,
  `lib/helpers/challenge.js`, `lib/provider.js`): `features.attestClientAuth` accepts a
  deployment-supplied `getAttestationSignaturePublicKey(ctx, header, payload, client)`
  callback to resolve the attester key, and a configured 32-byte `challengeSecret`
  shared by all instances of a deployment.
- **MoonOIDC**: `Features` exposes `attestClientAuth` (with
  `additionalSecuritySignal`: `false`/`optional`/`required`) and
  `Provider::authenticate_client` accepts the `OAuth-Client-Attestation`,
  `OAuth-Client-Attestation-PoP` and `DPoP` headers. Attestation JWTs are verified with
  the client's registered `jwks` entries (RS256), PoP JWTs with the attestation
  `cnf.jwk`, jti replay is shared with the assertion replay cache, the deterministic
  HKDF-SHA-256 challenge window is implemented in `challenge.mbt`, and `POST /challenge`
  returns `attestation_challenge` plus `OAuth-Client-Attestation-Challenge` (and
  `DPoP-Nonce` when nonce enforcement is on). Both `attest_jwt_client_auth` and
  `attest_jwt_client_auth_dpop` are accepted for configured and registered clients.
- **Divergence**: the attester key is the client's registered `jwks` rather than a host
  resolver callback, and the challenge secret is generated per `Provider` instance,
  since the JSON configuration has no bytes field. Combined DPoP attestation is wired on
  the token endpoint, where the host verifies DPoP proofs; the `use_attestation_challenge`
  response does not yet echo a fresh challenge header on every error path.
- **Evidence**: `s60_wbtest.mbt` (attestation/PoP verification, combined DPoP mode,
  additionalSecuritySignal, challenge window, discovery fields).

---

## D-022 — Client ID Metadata Document host cache and hooks

> **Current decision:** Local revision: metadata clients have a separate expiring two-generation cache, max-age/Expires handling, cacheDuration bounds, allow_fetch/allow_client hooks, and host-side serialization of successful concurrent fetches. Failed-fetch coalescing and complete request-context/error mapping still require upstream comparison.

- **Upstream** (`lib/helpers/client_id_metadata_document.js`): documents are cached in an
  LRU bounded at 100 entries with a lifetime parsed from `Cache-Control: max-age` or
  `Expires` clamped to the configured `cacheDuration` (default 30s..86400s), with
  `allowFetch` and `allowClient` callbacks.
- **MoonOIDC**: `is_valid_client_id_url` and `validate_client_id_metadata_document`
  implement the draft-03 URL and metadata rules; when
  `features.clientIdMetadataDocument` is enabled the server fetches an https document on
  first use and registers the parsed client (feature discovery publishes
  `client_id_metadata_document_supported: true`).
- **Divergence**: the registered dynamic client is the in-process cache, so document
  `Cache-Control`/`Expires` lifetimes, the 100-entry LRU, and the `allowFetch`/`allowClient`
  callbacks are not modelled; fetch failures simply leave the client unknown.
- **Evidence**: `s60_wbtest.mbt` (URL rules, metadata validation, discovery member).

---

## D-023 — extraParams accepts null placeholders in JSON configuration

> **Current decision:** Local fix: Provider::new(extra_param_validators~) accepts typed validators with the full AuthorizationRequest, optional value and Client. Validators run for absent values too and return OAuthError through the trusted authorization error path. JSON remains names/null entries, as functions are supplied programmatically.

- **Upstream** (`defaults.js#extraParams`): `extraParams` is a Set or object of
  per-parameter validator functions.
- **MoonOIDC**: `Provider::new(extra_params~)` takes configured names (no validator
  callbacks), and the configuration file accepts `extraParams`/`extra_params` as an array
  of names or an object whose values are `null`. Configured names survive authorization
  validation, PAR and the interaction view as `Map[String, Json]` values.
- **Divergence**: function validators cannot be supplied through JSON, so only the
  configured-name membership filter is implemented.
- **Evidence**: `s58_wbtest.mbt`.

---

## D-024 — Host-owned network, keys, views and static model surfaces

> **Current decision:** Scope decision: reopened. Host-owned I/O is a valid architectural boundary only when equivalent callbacks and working integration hosts exist. Missing algorithms, self-signed mTLS, adapter-backed models, resource metadata callbacks, mutable model APIs, event coverage and signed-cookie options are implementation work, not accepted exclusions.

- **Upstream** exposes callback hooks and model classes for several host concerns:
  `configuration.jwks` / `fetch`, `interactions.url`, `features.mTLS` certificate
  callbacks, `features.ciba` notification delivery, `features.fapi` host policies,
  `features.externalSigningSupport`, `features.resourceIndicators.getResourceServerInfo`,
  and adapter-backed `InitialAccessToken`/`ResourceServer` models.
- **MoonOIDC**: the MoonBit engine keeps the protocol decisions and leaves network,
  signing keys, HTML views and persistence to the host:
  - signing keys are host-managed files with rotation (`generate_key`/`keys_from_json`)
    and the `sign` callback emits RS256; configured `jwks`/algorithm inventory is limited
    to the algorithms this build implements (`RS256`, `HS256`, RSA-OAEP/AES-GCM/CBC);
  - external fetch is performed by the host (`cmd/server/registration.mbt`) with
    configurable `fetchResponseBodyLimits`, but a deployment-supplied fetch function is
    not injected into the library;
  - interaction views use the local account password form, `/interaction/:uid` and
    `/auth/:uid` (the default interaction URL), with the interaction URL/policy injectable
    programmatically (`set_interaction_checks`), not via JSON;
  - mTLS `tls_client_auth` consumes the trusted proxy's certificate subject; TLS stack
    certificate handling and `self_signed_tls_client_auth` are out of scope;
  - CIBA delivery returns `Ping`/`Push` descriptors to the host and the host owns the
    notification POST/retry/timeout; there is no built-in CIBA approval page;
  - `InitialAccessToken` is the host environment token/static bearer rather than an
    adapter-backed model; resource servers are configured as resource URIs with scope
    validation rather than a per-resource metadata callback;
  - protocol events are delivered as JSON payloads through `Provider::on`; endpoint
    error events are not emitted for every route, and the typed model classes are exposed
    as read-only entity views (`entities.mbt`) with `find_*` helpers.
- **Decision**: these are accepted host-boundary differences in this MoonBit profile;
  the protocol-visible behaviour remains covered by the unit tests and the parity registry
  marks each capability's remaining host-side gap explicitly.

---

## Not yet classified

These are known unknowns that need a measurement before they can become entries:

- Token response member presence (`scope` echo rules, `authorization_details` echo).
- Error `error_description` text where upstream tests treat it as a contract.
- Interaction details shape returned to the host.

---

## D-025 — Interaction results use a flattened host-shaped value

> **Current decision:** Scope decision: typed field layout may differ, but upstream login.remember, login.ts and consent.grantId semantics and top-level merge semantics require equivalent support. Current flattened value is insufficient; reopened.

- **Upstream** (`types/provider.d.ts#interactionResult`): a result is a nested object
  `{ login: { accountId, remember, ts, acr, amr }, consent: { grantId }, error,
  error_description }`, merged with `lastSubmission` at the top level.
- **MoonOIDC** (`flow.mbt#InteractionResult`): the same fields are carried as a typed
  `InteractionResult` value with optional `subject`, `consent`, `acr`, `amr`, `error`
  and `error_description` properties. `AuthorizationServer::interaction_result` stores
  it with `merge_with_last_submission` merging non-empty fields (an error submission
  replaces the previous result, as upstream does), returns the resume URL, and
  `interaction_finished` completes or denies the interaction. `interaction_details`
  exposes the saved result.
- **Decision**: accepted host-owned API shape (D-024). The grant id in an upstream
  consent result is not a host input here because grants are created by the engine when
  the authorization response is issued.
- **Evidence**: `s65_wbtest.mbt` (`interactionResult merges submissions and
  interactionFinished completes`).

---

## D-026 — The authorization response redirected with 302 instead of 303

- **Upstream** (`lib/response_modes/query.js`, `lib/response_modes/fragment.js`): both
  response modes set `ctx.status = 303` before redirecting to the client.
- **MoonOIDC before the fix** (`cmd/server/main_part2.mbt`): the authorization response
  answered `302 Found` for query and fragment modes, and `@oidc.Redirect` from a custom
  response mode did the same.
- **How observed**: `tests/differential/upstream/drive.mjs` drove both servers with the
  same request and compared the observation `authorization.unconfigured_response_type`:
  upstream answered 303, MoonOIDC 302. The status code is part of the compared contract
  (`docs/parity/upstream-baseline.json#comparison_rules.compared`).
- **Reproduction**: `GET /auth?response_type=code+token&...` → upstream `303` with
  `error=unsupported_response_type` in the fragment, MoonOIDC `302` with the same body.
- **Fixed**: the host now answers `303 See Other` for the query/fragment redirect and for
  a custom response mode's `Redirect` result. `form_post` and `web_message` were already
  correct (200/400 with a rendered body).
- **Evidence**: `tests/differential/upstream/drive.mjs --compare` — the observation
  `authorization.unconfigured_response_type` now agrees; the whole suite stays green
  (`moon test`, 381 passed).

---

## D-027 — Refresh tokens were issued unconditionally, and `offline_access` was never dropped

Two related upstream rules were missing. Both were found by running the reference server
rather than by reading source alone.

- **Upstream, issuance** (`lib/helpers/defaults.js#issueRefreshToken`,
  `lib/helpers/grant_refresh_token.js#shouldIssueRefreshToken`): a token response carries a
  refresh token only when the client is allowed the `refresh_token` grant *and*
  `hasOfflineAccess(ctx, source)` — the grant includes `offline_access`, the token has no
  resource audience (`source.aud === undefined`), and the grant's filtered OIDC scope still
  contains `offline_access`. Otherwise the response has no `refresh_token` member at all.
- **Upstream, scope admission** (`lib/actions/authorization/scopes.js`): an
  `offline_access` request is silently removed from the granted scope unless the response
  type returns a code, the request prompts for consent, and the client is allowed the
  `refresh_token` grant.
- **MoonOIDC before the fix**: `flow_part2.mbt#redeem` and `device.mbt` issued a refresh
  token on every code/device/CIBA grant regardless of scope, and `authorization.mbt` kept
  `offline_access` in the granted scope unconditionally.
- **How observed**: `tests/differential/upstream/drive.mjs` compared
  `token.members` for a plain `openid profile` code flow — upstream returned
  `access_token, expires_in, id_token, scope, token_type`, MoonOIDC added
  `refresh_token`. A follow-up probe against the reference server (a client allowed
  `refresh_token`, `scope=openid profile offline_access`) showed the two upstream
  behaviours together: without `prompt=consent` the response is
  `scope="openid profile"` and no refresh token; with `prompt=consent` it is
  `scope="openid profile offline_access"` and a refresh token is issued.
- **Reproduction**: `POST /token` with `grant_type=authorization_code` for a code granted
  `openid profile` → upstream has no `refresh_token` member; MoonOIDC had one.
- **Fixed**:
  - `refresh_rotation.mbt` adds `IssueRefreshTokenFacts` and
    `default_issue_refresh_token`, the upstream policy verbatim;
  - `Provider::new(issue_refresh_token~)` accepts a deployment callback, mirroring
    `configuration.issueRefreshToken`;
  - `flow_part2.mbt#redeem` and `device.mbt#issue_grant_tokens` (which also serves CIBA)
    ask the policy before minting a refresh token and omit the member when it declines;
  - `authorization.mbt` drops `offline_access` under the upstream conditions.
- **Evidence**: 41 existing tests had silently depended on the unconditional issuance and
  were moved onto the upstream semantics: a shared `refresh_request()` helper (scope
  `openid profile offline_access` + `prompt=consent`) plus `issue_refreshable_code`, and a
  `diff_offline_code` helper in `tests/differential/differential_test.mbt`. The resource
  suites (`s15_wbtest.mbt`) exercise binding across rotation, so they opt in explicitly
  through the new `issue_refresh_token` callback, which is exactly the upstream extension
  point. `moon test --target native --deny-warn` is 381/381.

### Still not modelled

- The upstream callback receives the live `ctx` and `source`; the MoonBit port passes the
  facts a policy needs (`client_id`, `scopes`, `refresh_token_grant_allowed`,
  `has_resource_audience`) as a typed value, consistent with D-011 and D-024.

---

## D-028 — `auth_time` and `sid` were unconditional ID Token claims

- **Upstream**:
  - `auth_time` — `lib/actions/authorization/claims.js#assignClaims` assigns it only
    when the request carried `max_age`, the client has `require_auth_time`, or the
    request prompted for `login`.
  - `sid` — `lib/helpers/process_response_types.js` sets it only when
    `Client#includeSid()`, which is `backchannelLogoutUri && backchannelLogoutSessionRequired`
    (`lib/models/client.js`, default `false`).
- **MoonOIDC before the fix**: `flow_part2.mbt#redeem` put both `auth_time` and `sid`
  into every ID Token; the refresh path did the same for `sid`. `Client.require_auth_time`
  was parsed from configuration and never read.
- **How observed**: `tests/differential/upstream/drive.mjs` compared `id_token.claims`
  for a plain `code` flow — upstream `names` were
  `aud, exp, iat, iss, nonce, sub`, MoonOIDC added `auth_time` and `sid`.
- **Reproduction**: `POST /token` for a `code` granted `openid profile` → upstream's ID
  Token has no `auth_time` and no `sid`.
- **Fixed**:
  - `Client.backchannel_logout_session_required` is now client metadata (config file and
    RFC 7591 registration), with `Client::include_sid()` implementing upstream's rule;
  - `AuthorizationServer::auth_time_is_requested` implements `assignClaims`, and both the
    code-exchange and refresh ID Token paths consult it;
  - `CodeTicket` carries `prompt` and `max_age` (and persists them), because the token
    endpoint decides `auth_time` from the authorization request it is completing.
- **Evidence**: `tests/differential/upstream/drive.mjs --compare` — `id_token.claims` now
  agrees on every claim name and value; `moon test --target native --deny-warn` is
  381/381. Three tests that asserted the unconditional behaviour (`s8_wbtest.mbt`,
  `flow_wbtest.mbt`, `s6_wbtest.mbt`) were updated to request what upstream requires:
  `prompt=login` for `auth_time`, and `backchannel_logout_session_required` for `sid`.

---

## D-029 — `client_credentials` demanded a confidential client

- **Upstream** (`lib/actions/token.js`): the only client-side gate is
  `allowedGrantTypeCheck` — `ctx.oidc.client.grantTypeAllowed('client_credentials')`.
  There is no confidentiality requirement; a client that lists the grant may use it.
- **MoonOIDC before the fix** (`device.mbt#client_credentials`): refused any client whose
  `auth_method` was `none` with `unauthorized_client`.
- **How observed**: `tests/differential/upstream/drive.mjs` sent
  `grant_type=client_credentials&client_id=diff-web` (a public client) — upstream answered
  `200`, MoonOIDC `400 unauthorized_client`.
- **Reproduction**: the same request against both servers.
- **Fixed**: the guard is now `client.grant_types.contains("client_credentials")`, which is
  upstream's rule, with upstream's error description.
- **Evidence**: `client_credentials` now agrees in the differential run. Tests whose clients
  relied on the old behaviour (`s3_wbtest.mbt`, `s7_wbtest.mbt`, `s65_wbtest.mbt`,
  `s56_wbtest.mbt`, `client_auth_wbtest.mbt`) declare the grant explicitly, which is what
  upstream requires of a client that uses it.

---

## D-030 — The JOSE `typ` header on access and ID tokens

- **Upstream**:
  - JWT access tokens carry `typ: at+jwt` (`lib/models/formats/jwt.js:155,186`);
  - ID Tokens carry only `alg` and `kid` — no `typ` (`lib/models/id_token.js` sets
    `signOptions.fields = { kid }` and nothing else).
- **MoonOIDC before the fix** (`cmd/server/main.mbt`): one signer produced `typ: "JWT"`
  for both, so access tokens said `JWT` instead of `at+jwt` and ID Tokens carried a `typ`
  upstream does not send.
- **How observed**: the differential driver decoded the JOSE header of both tokens. The
  ID Token header differed by `typ`; the access token's `typ` is part of the compared
  token semantics (`docs/parity/upstream-baseline.json#comparison_rules.compared`).
- **Reproduction**: decode the header of `access_token` and `id_token` from `POST /token`.
- **Fixed**: `AuthorizationServer::set_access_token_signer` mirrors the existing
  `set_response_signer`/`set_introspection_signer` pattern, the host signs access tokens
  with `typ: at+jwt`, and `sign_jwt` omits `typ` when the caller passes an empty value, so
  ID Tokens carry only `alg` and `kid`.
- **Evidence**: `id_token.claims` agrees on the header in the differential run;
  `moon test --target native --deny-warn` is 381/381.

---

## D-031 — Discovery published `check_session_iframe` and omitted several upstream members

- **Upstream** (`lib/actions/discovery.js`, `lib/helpers/defaults.js#discovery`):
  - never emits `check_session_iframe`;
  - emits `claim_types_supported: ['normal']` from the discovery defaults;
  - emits `backchannel_user_code_parameter_supported` and
    `backchannel_authentication_request_signing_alg_values_supported` (the asymmetric
    request-object algorithms) with CIBA;
  - emits `authorization_details_types_supported` when rich authorization requests are on.
- **MoonOIDC before the fix**: published `check_session_iframe` (a Session Management 1.0
  addition upstream does not make) and none of the four members above.
- **How observed**: `discovery.metadata` member sets in the differential run.
- **Reproduction**: `GET /.well-known/openid-configuration` on both servers.
- **Fixed**: `check_session_iframe` is no longer published (the `session_state` value still
  travels in authorization responses), `claim_types_supported` is emitted, the two CIBA
  members are emitted with CIBA, and `authorization_details_types_supported` is emitted when
  `rar_types` is configured.
- **Evidence**: `discovery.metadata` now differs only by members that depend on
  configuration the differential harness does not enable (the four encryption/algorithm
  members, and RAR types, which need `rar_types`); `s41_wbtest.mbt` asserts the absence of
  `check_session_iframe`; the suite is 381/381.

---

## D-032 — JSON error responses lacked the `charset` parameter

- **Upstream** (Koa, the host framework): an error answered as JSON carries
  `Content-Type: application/json; charset=utf-8`.
- **MoonOIDC before the fix** (`cmd/server/main_part2.mbt`): `application/json`.
- **How observed**: `userinfo.get` in the differential run compared the content type of a
  `401`.
- **Reproduction**: `GET /me` without a token on both servers.
- **Fixed**: the error writer sets `application/json; charset=utf-8`.
- **Evidence**: `userinfo.get` agrees in the differential run; the suite is 381/381.

---

## D-033 — The device authorization response echoed `interval` and `scope`

- **Upstream** (`lib/actions/authorization/device.js#deviceAuthorizationResponse`): the
  body is exactly `device_code`, `user_code`, `verification_uri`,
  `verification_uri_complete` and `expires_in`. The polling interval is internal, and the
  granted scope is not echoed.
- **MoonOIDC before the fix** (`device.mbt`): also returned `interval` and `scope`.
- **How observed**: `device.authorize` in the differential run.
- **Reproduction**: `POST /device/auth` on both servers.
- **Fixed**: the response carries upstream's five members.
- **Evidence**: `device.authorize` agrees in the differential run; `s3_wbtest.mbt` asserts
  the upstream shape (no `interval`, no `scope`, `verification_uri_complete` present); the
  suite is 388/388.

---

## D-034 — Introspection refused a public client instead of answering `active: false`

- **Upstream** (`lib/helpers/defaults.js#introspectionAllowedPolicy`): the default policy
  returns `false` — which renders `{ "active": false }` — only when a public client
  (`clientAuthMethod === 'none'`) asks about a token belonging to a *different* client.
  It never refuses a public client outright.
- **MoonOIDC before the fix** (`cmd/server/main.mbt`): answered `401 invalid_client` for
  any public caller.
- **How observed**: `introspection.active_token` in the differential run — upstream
  `200 {"active":false}`, MoonOIDC `401`.
- **Reproduction**: `POST /token/introspection` with `client_id` of a public client.
- **Fixed**: a public caller is answered by the engine, which scopes its answer to the
  calling client, so another client's token reads `active: false`.
- **Evidence**: `introspection.active_token` agrees in the differential run; the suite is
  388/388.

---

## D-035 — The interaction page is rendered instead of redirecting to `/interaction/:uid`

- **Upstream** (`lib/actions/authorization/interactions.js`): when an authorization request
  needs user interaction, the endpoint sets `303` and redirects to the configured
  interaction URL (`/interaction/:uid` by default), storing the uid behind the short-lived
  interaction cookie. The HTML is served by that route, not by `/auth`.
- **MoonOIDC** (`cmd/server/main_part2.mbt`): `/auth` renders the login page inline and
  `POST /login` completes the interaction; there is no `/interaction/:uid` route and no
  303 on the authorization request.
- **How observed**: `authorization.http_post` and `par.use_request_uri` in the differential
  run — upstream `303`, MoonOIDC `200` with the rendered page.
- **Reproduction**: `POST /auth` with valid parameters, or
  `GET /auth?request_uri=<pushed request>`, on both servers.
- **Fixed**: `/auth` (and a pushed authorization request used through `/auth`) now answers
  `303 See Other` with `Location: /interaction/<uid>` when an interaction is needed, and
  binds that interaction to the browser through the short-lived resume cookie
  (`<uid>:<browser>`), exactly as upstream stores it. The page is served by the existing
  `/interaction/:uid` route, which accepts either the session cookie (a signed-in browser)
  or the resume cookie (a browser that has not signed in yet).
- **Evidence**: the bilateral run's `authorization.http_post` and `par.use_request_uri`
  observations now agree (both `303`), and a full manual walk — `/auth` → 303 →
  `/interaction/:uid` 200 → POST → 303 to the client with a code — completes. The suite is
  388/388.

---

## D-036 — A malformed request object is answered locally

- **Upstream** (`lib/actions/authorization/process_request_object.js`,
  `lib/helpers/errors.js#InvalidRequestObject`): a `request` parameter that cannot be
  parsed is `invalid_request_object`, delivered through the client's registered
  `redirect_uri` like every other authorization error.
- **MoonOIDC** (`cmd/server/main_part2.mbt#resolve_authorization_request`): the request
  object is opened before the engine sees the request, and a failure raises `BadInput`,
  which the host answers locally as `400`.
- **How observed**: `jar.malformed_request_object` in the differential run — upstream
  `303` with `error=invalid_request_object` on the callback, MoonOIDC `400`.
- **Reproduction**: `GET /auth?client_id=<public client>&request=not-a-jwt`.
- **Fixed**: `Provider::trusted_error_response` runs only the first validation phase (the
  client and its registered redirect_uri) and returns the error response for a trusted
  pair; the host raises it as a `BadInput::Deliver` value, which
  `handle_authorization_branch` sends through the registered redirect_uri. A client that
  cannot be trusted still gets the local answer, which is upstream's own split.
- **Evidence**: `jar.malformed_request_object` now agrees in the bilateral run — both
  answer `303` with `error=invalid_request_object`; the suite is 388/388.

---

---

## D-038 — `implicit` was advertised only for a `token` response type

- **Upstream** (`lib/helpers/client_schema.js`): a client whose `response_types` contain
  `token` **or** `id_token` gets the `implicit` grant, because a response type that
  returns an ID Token without a code is an implicit flow. `lib/helpers/configuration.js`
  adds `implicit` for a configured response type containing `token`.
- **MoonOIDC before the fix** (`config.mbt`): only `token` was checked, so with the
  default response types (`code id_token`, `code`, `id_token`, `none`) it did not
  advertise `implicit` while upstream did.
- **How observed**: `discovery.metadata` in the bilateral run compared
  `grant_types_supported`; a direct probe of the reference server confirmed that
  `responseTypes: ['code', 'id_token']` yields `implicit` while `['code']` does not.
- **Reproduction**: `GET /.well-known/openid-configuration` on both servers with the
  default response types.
- **Fixed**: the derivation treats `id_token` like `token`, matching upstream.
- **Evidence**: `discovery.metadata` now differs only in the accepted OID4VCI grants
  (D-039); `s50_wbtest.mbt` and `provider_wbtest.mbt` assert the corrected list; the
  suite is 388/388.

---

## D-039 — OID4VCI grants are advertised by default

> **Current decision:** Local fix: openid4vci defaults off, and its grant/credential metadata is not published by a default provider. The demo opts in explicitly. Its enabled experimental profile still requires the broader P5 comparison.

- **Upstream** (`lib/helpers/features.js#EXPERIMENTS`): `openid4vci` is an experimental
  feature that is off unless a deployment enables it, so `pre-authorized_code` does not
  appear in `grant_types_supported` by default.
- **MoonOIDC** (`features.mbt`): `openid4vci` defaults to on, so the grant is advertised.
- **How observed**: `discovery.metadata` in the bilateral run.
- **Decision**: accepted, and the same shape as D-012 (this build defaults implemented
  features on rather than following upstream's opt-in defaults). The grant is only
  advertised because the capability is implemented; a deployment that wants upstream's
  surface sets `"features": {"openid4vci": false}` — which is what
  `tests/differential/upstream/moonoidc.json` now does so the bilateral discovery
  surfaces agree on the grant list.
- **Not a divergence**: `token_exchange` is likewise advertised because this build
  implements RFC 8693 as a built-in grant, while upstream v9.16.1 ships it only as a
  `registerGrantType` example (see D-040).

---

## D-040 — Token exchange is a built-in grant rather than a custom one

> **Current decision:** Local fix: tokenExchange is an opt-in MoonOIDC extension, disabled by default. Default discovery omits it and the token endpoint refuses it with unsupported_grant_type. Existing extension tests/demo enable it explicitly; upstream custom grant registration remains available.

- **Upstream** (`types/oidc-provider-tests.ts`, `lib/actions/grants/`): v9.16.1 has six
  grant handlers and no RFC 8693 handler; token exchange appears only as a
  `provider.registerGrantType('urn:ietf:params:oauth:grant-type:token-exchange', …)`
  example in the type tests.
- **MoonOIDC** (`token_exchange.mbt`): RFC 8693 is implemented as a built-in grant, with
  narrowing-only semantics (the requested scope must be a subset of the subject token's,
  the audience must be a registered resource, and no refresh token is issued).
- **How observed**: `token_exchange.deployment_support` in the bilateral run — the
  reference server answers `unsupported_grant_type`, MoonOIDC issues a narrowed token.
- **Decision**: accepted as a capability beyond the baseline, not a divergence. Matching
  upstream here would mean deleting working functionality. A deployment that wants the
  upstream surface registers nothing and gets the same `unsupported_grant_type`; the
  differential driver records the two answers instead of comparing them.

---

## D-041 — Untrusted-client errors are JSON instead of an HTML page

- **Upstream** (`lib/actions/authorization/*`, `lib/shared/re_render_errors.js`): when a
  request has no trusted redirect recipient (unregistered `client_id`, unregistered or
  unsafe `redirect_uri`, malformed request object), the authorization server renders an
  HTML error page (`text/html`) rather than returning a JSON error.
- **MoonOIDC** (`cmd/server/main.mbt`): the reference host answers the same cases with a
  JSON error body (`application/json`; the `charset` parameter was aligned in D-032).
- **How observed**: bilateral run — the `unconfigured` / `unknown client` / `bad redirect`
  observations differ in content type and body.
- **Decision**: fixed — `handle_authorization_branch` (`cmd/server/handlers_extra.mbt`)
  now answers `Untrusted` and the un-trusted `BadInput` cases on `/auth` with the upstream
  `renderError` HTML page (`send_authorization_error_page`), status 400 `text/html`. The
  engine's accept/reject decision is unchanged; only the host rendering changed.

---

## D-042 — JWKS key inventory differs

- **Upstream**: the reference host uses the fixed `example/support/configuration.js`
  JWKS.
- **MoonOIDC** (`keystore.mbt`, `cmd/server/main.mbt`): the host generates its own RSA-2048
  signing key at first start and keeps a separate request-object encryption key.
- **How observed**: bilateral run — the `jwks` observation differs (kid and key material).
- **Decision**: accepted — signing key material is per-deployment and must never be
  copied into the comparison; the driver compares the JWKS shape (RSA `sig` RS256 key
  present), not the bytes. Not a behaviour divergence.

---

## D-043 — RAR `authorization_details_types_supported` differs

- **Upstream** (`lib/actions/discovery.js`): when `richAuthorizationRequests.enabled` the
  member is emitted as `Object.keys(types)`, so with no configured types it is an empty
  array (`[]`), not absent.
- **MoonOIDC** (`config.mbt`): rich authorization requests are on by default, but the
  member was only emitted when at least one type was configured, so the no-types case
  omitted it.
- **How observed**: bilateral run — the `discovery.metadata` `members` list differed.
- **Decision**: fixed — `config.mbt` now always emits
  `authorization_details_types_supported` (an empty array when no types are configured),
  matching upstream's emission rule. The value still reflects deployment configuration.

---

## D-044 — Encryption discovery members differ

> **Current decision:** Scope decision: reopened. Deployment-specific inventory is acceptable only under equivalent configured supported algorithms; a narrower algorithm implementation cannot be relabelled a deployment difference.

- **Upstream**: the reference host enables `encryption`, publishing the algorithm members
  for its example configuration.
- **MoonOIDC** (`jwe.mbt`, `config_part2.mbt`): publishes the encryption members for the
  algorithms this build implements (RSA-OAEP(-256) with A256GCM and the CBC-HMAC family),
  enabled by default.
- **How observed**: bilateral run — `*_encryption_alg_values_supported` /
  `id_token_encryption_*` members differ.
- **Decision**: accepted — both sides implement JWE; the members reflect the deployment's
  enabled algorithms, not a behaviour difference. Aligning the differential configs would
  make them agree; no engine change.
---

## D-045 — Challenge endpoint does not issue `c_nonce` for openid4vci

- **Upstream** (`lib/actions/challenge.js`): `POST /challenge` returns `{}` plus
  `c_nonce` when the OpenID4VCI nonce provider is enabled, a `dpop-nonce` response
  header when a DPoP nonce is required, and `attestation_challenge` (body and
  `oauth-client-attestation-challenge` header) when attestation client auth is enabled.
- **MoonOIDC** (`cmd/server/main.mbt` challenge branch): the `/challenge` route is only
  mounted when `features.attestClientAuth` is enabled and returns only
  `attestation_challenge` and an optional `DPoP-Nonce` header. It never issues `c_nonce`
  for OpenID4VCI, so a wallet implementing the OpenID4VCI challenge flow cannot obtain a
  nonce from `/challenge`; it has to use the `c_nonce` returned by the token endpoint or
  credential endpoint instead.
- **How observed**: migrated upstream test
  `test/openid4vci/openid4vci.test.js` ("issues c_nonce from challenge endpoint") has no
  MoonOIDC counterpart: `AuthorizationServer::issue_vci_nonce` exists (`vci.mbt`) but is
  private and the host `/challenge` handler does not call it.
- **Decision**: fixed — `AuthorizationServer::issue_vci_nonce` is public,
  `Provider::credential_issuer_metadata` publishes `nonce_endpoint`, the host `/challenge`
  route is mounted when `openid4vci`, a DPoP nonce requirement or `attestClientAuth` is
  enabled, and the handler returns `c_nonce` (+ `c_nonce_expires_in`) for `openid4vci`
  alongside the attestation challenge and `DPoP-Nonce`. `endpoint.challenge` is
  `verified`.
- **Evidence**: `upstream_mirror_wbtest.mbt` (`migrated upstream: challenge endpoint issues
  c_nonce for openid4vci`) and `cmd/server/main_wbtest.mbt` (`migrated upstream: challenge
  route issues c_nonce, attestation challenge and DPoP nonce`); the suite is 485/485.

---

## D-046 — Unregistered `response_mode` answered `invalid_request`

- **Upstream** (`lib/actions/authorization/response_parameters.js#checkResponseMode`): a
  requested response mode that is not registered (including `web_message` when its feature
  is disabled) is rejected with `unsupported_response_mode` ("unsupported response_mode
  requested"); a registered mode that is illegal for the response type stays
  `invalid_request`.
- **MoonOIDC before the fix** (`authorization.mbt`): every response mode rejected by
  `resolve_response_mode` was answered `invalid_request`.
- **How observed**: porting `test/custom_response_modes/custom_response_modes.test.js`
  ("handles invalid response_mode values") to `upstream_mirror_wbtest.mbt` — the migrated
  assertion expected `unsupported_response_mode`.
- **Reproduction**: `GET /auth?...&response_mode=foo` → upstream
  `error=unsupported_response_mode`, MoonOIDC `error=invalid_request`.
- **Decision**: fixed — response mode validation now distinguishes an unregistered or
  feature-disabled mode (`unsupported_response_mode`) from a registered mode that is
  illegal for the response type (`invalid_request`). `provider_wbtest.mbt` and
  `s46_wbtest.mbt` were updated to the upstream error code.
- **Evidence**: `upstream_mirror_wbtest.mbt` (`migrated upstream: api registerResponseMode
  renders success and error results`); suite 485/485.

---

## D-047 — CIBA accepted a client without the CIBA grant

- **Upstream** (`lib/actions/authorization/client.js#checkClientGrantType`): the
  backchannel authentication route resolves the client and then refuses it with
  `invalid_request` when `grant_types` does not include
  `urn:openid:params:grant-type:ciba`. A request is therefore never created for such a
  client, and polling the token endpoint for a non-existent request answers `invalid_grant`
  (`lib/helpers/grant_source.js#findGrantSource`).
- **MoonOIDC before the fix** (`ciba.mbt#backchannel_authenticate`): any known client was
  accepted, a `BackchannelAuthenticationRequest` was created, and the token endpoint poll
  answered `authorization_pending`.
- **How observed**: the bilateral run's `ciba.*` observations — `diff-web` is public and does
  not register the CIBA grant, yet MoonOIDC created a request and answered
  `authorization_pending` where upstream refused the backchannel request.
- **Reproduction**: `POST /backchannel` with `client_id=diff-web` (a client without the CIBA
  grant) → upstream 400 `invalid_request`, MoonOIDC 200 with `auth_req_id`.
- **Decision**: fixed —
  - `backchannel_authenticate` refuses a client whose `grant_types` omit
    `urn:openid:params:grant-type:ciba` with `invalid_request` (upstream's wording), before
    any request is created;
  - `ciba_token` answers `invalid_grant` (not `expired_token`) for an unknown request,
    matching upstream `findGrantSource`;
  - a new `ciba_client()` test fixture registers the grant so the existing poll/ping/push/
    expiry/replay tests keep exercising the eligible path instead of the refusal.
- **Evidence**: `s22_wbtest.mbt` (`the backchannel endpoint refuses a client without the CIBA
  grant`, plus the poll error for the never-created request); `ciba_client()` in
  `provider_wbtest.mbt`; `tests/differential/upstream/drive.mjs` (`ciba.unregistered_grant_*`
  for the refusal and `ciba.eligible_*` for a registered `diff-ciba` client).

---

## D-048 — A non-form POST /auth answered JSON instead of the HTML error page

- **Upstream** (`lib/actions/authorization/*`, `lib/shared/re_render_errors.js`,
  `lib/shared/selective_body.js`): when `enableHttpPostMethods` is on, a POST to the
  authorization endpoint with a body that cannot be read as a form (for example a
  non-form `Content-Type`) has no trusted redirect recipient, so it is rendered as the
  HTML error page (`text/html`, status 400).
- **MoonOIDC before the fix** (`cmd/server/handlers_extra.mbt#handle_authorization_branch`,
  `cmd/server/main_part2.mbt#post_form_parameters`, `cmd/server/main.mbt`): the same request
  raised `BadInput` from `post_form_parameters` before the branch's error handler ran, so it
  fell through to the host's generic JSON error path (`application/json` `invalid_request`).
- **How observed**: bilateral run — `authorization.http_post_content_type` differed in
  content type and body (D-041 had only fixed the trusted/GET path).
- **Reproduction**: `POST /auth` with `Content-Type: application/json` and body `{}` →
  upstream 400 `text/html`, MoonOIDC 400 `application/json`.
- **Decision**: fixed — the parameter-reading step in `handle_authorization_branch` is now
  covered by the same `send_authorization_error_page` path as an untrusted client, so a
  non-form POST (or a request whose parameters cannot be read) renders the HTML error page
  and never leaks an error to a redirect_uri that was never validated. The token/userinfo
  JSON error protocol is unchanged.
- **Evidence**: `cmd/server/main_wbtest.mbt` (`the authorization error page renders HTML for
  untrusted requests`); `tests/differential/run.mbtx`
  (`authorization.http_post_content_type`, `authorization.http_post_ignores_query` now expect
  the HTML page); `tests/differential/upstream/drive.mjs` records `content_type` on the
  untrusted authorization observations.
