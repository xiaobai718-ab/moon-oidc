# Behavioural divergences (upstream v9.16.1 vs MoonOIDC)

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
| D-006 | UserInfo POST | open | medium |
| D-007 | end_session confirm/success | open | medium |
| D-008 | feature toggles | fixed | high |
| D-012 | feature defaults (all-on vs opt-in) | accepted | medium |
| D-009 | JWT introspection response profile | open | medium |
| D-010 | cookie names/attributes | open | medium |
| D-011 | dynamic TTL / per-client policy hooks | open | high |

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
- **Decision**: add POST and CORS handling.

## D-007 — end_session has no confirm/success flow

- **Upstream**: `POST /session/end/confirm`, `GET /session/end/success`, and (with
  `enableHttpPostMethods`) `POST /session/end`.
- **MoonOIDC**: a single `GET /end_session`.
- **Decision**: add the confirmation flow, which is also where the "are you sure" UX lives.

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
  signed JWT with its own media type and the introspection object as payload.
- **MoonOIDC** (`introspection.mbt`, `cmd/server/main.mbt`): the same object signed by the
  host signer, served as `application/jwt`; `typ`, outer claims and encryption are not
  modelled.
- **Status**: the structural difference is known; the exact member-level profile is **not
  yet measured** because the reference server cannot run in this sandbox (no Node). This
  entry stays `open` until a differential run or an upstream-source-derived fixture exists.

## D-010 — Session cookie names and attributes

- **Upstream**: cookie names derive from `cookieName('session')` (`_session`,
  `_session.sig` by default), with `cookies.long.key`/`short.key` rotation secrets.
- **MoonOIDC** (`cmd/server/main.mbt`): a single `moon_oidc` cookie with hardcoded
  attributes.
- **Decision**: make cookie naming/attributes configurable and adopt the upstream-shaped
  two-cookie layout if the browser flow needs it.

## D-011 — No dynamic TTL or per-client policy hooks

- **Upstream**: `ttl`, `pkce.required`, `rotateRefreshToken`, `extraClientMetadata.validator`
  and `interactions.policy` are all callbacks.
- **MoonOIDC**: only `sign`, `accounts`, `store`, `observe`, `interaction_checks` and
  `registration_rules` are injectable; TTLs, PKCE policy and rotation are constants.
- **Decision**: introduce the missing callback ports together with `config.ttl` so the
  engine stops hardcoding decisions that upstream leaves to the deployment.

---

## Not yet classified

These are known unknowns that need a measurement before they can become entries:

- Discovery member-by-member parity for the same logical configuration.
- Token response member presence (`scope` echo rules, `authorization_details` echo).
- Error `error_description` text where upstream tests treat it as a contract.
- CORS preflight behaviour on token/introspection/revocation.
- Interaction details shape returned to the host.
