# Parity registry (generated)

> This file is rendered from `docs/parity/capabilities.json` by `moon run tools/parity_report.mbtx`.
> Do not edit it by hand; edit the registry and re-run the generator. `--check` fails when the two disagree.

Baseline: `docs/parity/upstream-baseline.json` (upstream oidc-provider v9.16.1, commit 6b5d64a4028a641e0f372bea4338394dc506cddc; MoonOIDC HEAD in that file).

Status vocabulary: `missing` | `partial` | `implemented-unverified` | `verified` | `blocked`. `verified` requires a recorded comparison with upstream (differential run or migrated upstream test); file existence never counts.

## Totals

| status | count |
| --- | --- |
| verified | 0 |
| implemented-unverified | 73 |
| partial | 40 |
| missing | 9 |
| blocked | 0 |
| **total** | **122** |

## By dimension

| dimension | total | verified | implemented-unverified | partial | missing | blocked |
| --- | --- | --- | --- | --- | --- | --- |
| feature | 29 | 0 | 14 | 13 | 2 | 0 |
| endpoint | 17 | 0 | 15 | 1 | 1 | 0 |
| grant | 6 | 0 | 6 | 0 | 0 | 0 |
| response_mode | 5 | 0 | 4 | 1 | 0 | 0 |
| response_type | 4 | 0 | 4 | 0 | 0 | 0 |
| model | 17 | 0 | 11 | 6 | 0 | 0 |
| adapter | 2 | 0 | 0 | 2 | 0 | 0 |
| config | 29 | 0 | 15 | 11 | 3 | 0 |
| api | 10 | 0 | 2 | 5 | 3 | 0 |
| event | 3 | 0 | 2 | 1 | 0 | 0 |

## feature

| id | class | status | upstream | MoonOIDC | gap |
| --- | --- | --- | --- | --- | --- |
| `feature.backchannelLogout` | stable | **implemented-unverified** | lib/helpers/features.js#backchannelLogout; lib/actions/end_session.js | AuthorizationServer::logout_token, backchannel delivery (flow.mbt, cmd/server/main.mbt) | Signed logout token with iss/aud/sub/sid/events; delivery happens in the host. The feature switch gates delivery, logout_token and the backchannel_logout_supported/backchannel_logout_session_supported discovery members. |
| `feature.ciba` | stable | **partial** | lib/helpers/features.js#ciba; lib/actions/authorization/ciba.js; lib/actions/grants/ciba.js | /bc-authorize, ciba_approve (ciba.mbt, cmd/server/main.mbt) | poll/ping/push delivery objects exist, but there is no runnable approval channel or notification client in the host. |
| `feature.claimsParameter` | stable | **partial** | lib/helpers/features.js#claimsParameter; lib/actions/authorization/claims.js; lib/models/claims.js | parse_claims_parameter, select_claims, merge_id_token_claims (claims.mbt, flow.mbt) | id_token/userinfo members, essential treated as hard requirement; value/values and acr/amr semantics are absent; discovery publishes claims_parameter_supported: true. |
| `feature.clientCredentials` | stable | **implemented-unverified** | lib/helpers/features.js#clientCredentials; lib/actions/grants/client_credentials.js | AuthorizationServer::client_credentials (flow.mbt) |  |
| `feature.deviceFlow` | stable | **implemented-unverified** | lib/helpers/features.js#deviceFlow; lib/actions/authorization/device.js; lib/actions/grants/device_code.js | /device_authorization, /device, device_code grant (device.mbt, cmd/server/main.mbt) |  |
| `feature.devInteractions` | stable | **partial** | lib/helpers/features.js#devInteractions; lib/actions/interaction.js; lib/views/* | GET/POST /interaction/:uid and GET /interaction/:uid/abort plus POST /login form flow (flow.mbt, cmd/server/main.mbt) | The devInteractions route set now exists: GET renders login/consent forms with the pending interaction details, POST submits password/consent decisions, and /interaction/:uid/abort denies. The login form uses the local account password instead of upstream's login-account-id field, and prompts beyond login/consent are not modelled. |
| `feature.dPoP` | stable | **implemented-unverified** | lib/helpers/features.js#dPoP; lib/actions/authorization/sender_constraints.js | DPoP proof validation, jkt binding, nonce (dpop.mbt) |  |
| `feature.encryption` | stable | **partial** | lib/helpers/features.js#encryption | JWE ID Token, encrypted request object (jwe.mbt, flow.mbt, request_encryption.mbt) | ID Token encryption and request-object encryption exist; UserInfo encryption and the full alg/enc matrix do not. |
| `feature.fapi` | stable | **partial** | lib/helpers/features.js#fapi; lib/helpers/features/fapi.js | Provider::fapi + a handful of guards (config.mbt) | Only asymmetric client auth, code-only response types and sender-constrained tokens are enforced; the rest of the profile is host policy today. |
| `feature.introspection` | stable | **implemented-unverified** | lib/helpers/features.js#introspection; lib/actions/introspection.js | AuthorizationServer::introspect (flow.mbt) |  |
| `feature.jwtResponseModes` | stable | **partial** | lib/helpers/features.js#jwtResponseModes; lib/response_modes/jwt.js | query.jwt/fragment.jwt/form_post.jwt (authorization.mbt, flow.mbt) | The jwt response mode family exists, but client pre-registration metadata (authorization_signed_response_alg and friends) is not enforced the way upstream does. |
| `feature.jwtIntrospection` | stable | **implemented-unverified** | lib/helpers/features.js#jwtIntrospection; lib/actions/introspection.js | introspect_response -> Plain\|Signed (RFC 9701 JWT, encryption, Accept negotiation) (introspection.mbt, flow.mbt, config.mbt, cmd/server/main.mbt) | Signed RS256 answers use the typ=token-introspection+jwt header set by the host, carry iss/aud/iat and the RFC 7662 object in token_introspection, are served as application/token-introspection+jwt, and may be encrypted with RSA-OAEP/RSA-OAEP-256 + A256GCM/CBC-HMAC to the client's registered key. Encryption requires the JWT Accept value; without negotiation a signed client still receives JSON. |
| `feature.jwtUserinfo` | stable | **implemented-unverified** | lib/helpers/features.js#jwtUserinfo; lib/actions/userinfo.js | userinfo_response -> Plain\|Jwt (signed RS256, optionally encrypted to client jwks) (flow.mbt, config.mbt, config_file.mbt, registration.mbt, cmd/server/main.mbt) | A client with userinfo_signed_response_alg (and optionally userinfo_encrypted_response_alg/_enc) receives a JWT carrying the UserInfo claims plus iss/aud/iat/exp (exp equals the access token expiry), served as application/jwt; encryption uses RSA-OAEP/RSA-OAEP-256 with A256GCM or the CBC-HMAC family. The jwtUserinfo feature switch depends on userinfo and is advertised in discovery. |
| `feature.mTLS` | stable | **partial** | lib/helpers/features.js#mTLS; lib/helpers/client_auth.js | tls_client_auth via trusted proxy header, certificate-bound tokens (client_auth.mbt) | Only proxy-header tls_client_auth plus RFC 8705 cnf binding; no self_signed_tls_client_auth and no TLS stack certificate handling. |
| `feature.pushedAuthorizationRequests` | stable | **implemented-unverified** | lib/helpers/features.js#pushedAuthorizationRequests; lib/actions/authorization/pushed_authorization_requests.js | POST /par, request_uri (par.mbt, cmd/server/main.mbt) |  |
| `feature.registration` | stable | **implemented-unverified** | lib/helpers/features.js#registration; lib/actions/registration.js | POST /register (registration.mbt, cmd/server/registration.mbt) |  |
| `feature.registrationManagement` | stable | **implemented-unverified** | lib/helpers/features.js#registrationManagement; lib/actions/registration.js | GET/PUT/DELETE /register/:id (registration.mbt, cmd/server/registration.mbt) |  |
| `feature.requestObjects` | stable | **implemented-unverified** | lib/helpers/features.js#requestObjects; lib/actions/authorization/process_request_object.js | request= signed/encrypted JWT (request_object.mbt, request_encryption.mbt) |  |
| `feature.resourceIndicators` | stable | **implemented-unverified** | lib/helpers/features.js#resourceIndicators; lib/actions/authorization/scopes.js | resource parameter, audience handling (flow.mbt, config.mbt) |  |
| `feature.richAuthorizationRequests` | stable | **partial** | lib/helpers/features.js#richAuthorizationRequests | authorization_details (authorization.mbt, flow.mbt) | Only the OID4VCI openid_credential type is accepted; upstream keeps the details opaque and echoes them. |
| `feature.revocation` | stable | **implemented-unverified** | lib/helpers/features.js#revocation; lib/actions/revocation.js | AuthorizationServer::revoke, POST /revoke (flow.mbt) |  |
| `feature.rpInitiatedLogout` | stable | **partial** | lib/helpers/features.js#rpInitiatedLogout; lib/actions/end_session.js | GET/POST /session/end confirmation, POST /session/end/confirm, GET /session/end/success (flow.mbt, cmd/server/main.mbt, cmd/server/logout.mbt, cmd/server/session_hint.mbt) | GET end_session validates id_token_hint/client_id/post_logout_redirect_uri, stores the logout details behind an XSRF secret and renders the confirmation page (or a self-submitting form when no browser session exists); with enableHttpPostMethods POST /session/end reads the same parameters from the form body. POST confirm checks the XSRF, ends the session(s) with logout=yes, sends back-channel logout tokens, clears the cookie and redirects 303 to the registered post_logout_redirect_uri (forwarding state) or the success route. GET success renders the post-logout page and names the client. |
| `feature.rpMetadataChoices` | stable | **partial** | lib/helpers/features.js#rpMetadataChoices | subset of response-shape metadata (registration.mbt) | Registration accepts id_token_encrypted_response_*, introspection_signed_response_alg and sector_identifier_uri only. |
| `feature.userinfo` | stable | **partial** | lib/helpers/features.js#userinfo; lib/actions/userinfo.js | AuthorizationServer::userinfo, GET/POST/OPTIONS /userinfo with client-based CORS (flow.mbt, claims.mbt, cmd/server/main.mbt) | GET, POST, OPTIONS preflight and client-based CORS exist alongside scope narrowing, claims and DPoP/mTLS binding; signed/encrypted responses do not. |
| `feature.openid4vci` | experimental | **partial** | lib/helpers/features.js#openid4vci (experimental-01); lib/actions/credential.js; lib/actions/openid_credential_issuer.js | /.well-known/openid-credential-issuer, /credential, pre_authorized_code (vci.mbt, cmd/server/main.mbt) | Pre-authorized code, authorization_code variant, deferred issuance and offer URI exist; format is driven by our own credential configuration rather than the fixed upstream experiment surface. |
| `feature.webMessageResponseMode` | experimental | **implemented-unverified** | lib/helpers/features.js#webMessageResponseMode (individual-draft-01) | web_message and web_message.jwt response modes behind the webMessageResponseMode switch (features.mbt, authorization.mbt, flow.mbt, config.mbt, config_file.mbt, cmd/server/main.mbt) | Renders the postMessage page (removing any frame-ancestors restriction), supports web_message.jwt through the JARM signer, rejects unsupported relay mode (`web_message_uri`) with invalid_request, and adds iss to plain responses without an ID Token as upstream does. |
| `feature.externalSigningSupport` | experimental | **partial** | lib/helpers/features.js#externalSigningSupport (experimental-01) | sign callback injected by the host (flow.mbt, keystore.mbt) | The signer is already a host callback, which is the same idea, but there is no external signer adapter contract (async signing, key metadata, error propagation) and no test with a real remote signer. |
| `feature.attestClientAuth` | experimental | **missing** | lib/helpers/features.js#attestClientAuth (draft-12); lib/actions/challenge.js |  |  |
| `feature.clientIdMetadataDocument` | experimental | **missing** | lib/helpers/features.js#clientIdMetadataDocument (draft-03) |  |  |

## endpoint

| id | class | status | upstream | MoonOIDC | gap |
| --- | --- | --- | --- | --- | --- |
| `endpoint.authorization` | stable | **implemented-unverified** | lib/actions/authorization/index.js; route defaults.authorization=/auth | GET /authorize (authorization.mbt, flow.mbt, cmd/server/main.mbt) |  |
| `endpoint.authorization_resume` | stable | **partial** | lib/actions/authorization/resume.js; route authorization/:uid | POST /login continues the pending interaction (cmd/server/main.mbt) | Resumption is a single POST route rather than upstream's /auth/:uid GET resume route. |
| `endpoint.token` | stable | **implemented-unverified** | lib/actions/token.js | POST /token (flow.mbt, cmd/server/main.mbt) | The endpoint applies upstream's clientWithDPoP CORS profile, including the clientBasedCORS check before any grant consumes a code or refresh token. |
| `endpoint.userinfo` | stable | **implemented-unverified** | lib/actions/userinfo.js | GET/POST/OPTIONS /userinfo with client-based CORS and signed/encrypted JWT responses (flow.mbt, cmd/server/main.mbt) | POST form access_token, OPTIONS preflight, clientBasedCORS defaults and signed/encrypted response shapes follow upstream. |
| `endpoint.jwks` | stable | **implemented-unverified** | lib/actions/jwks.js | GET /jwks (keystore.mbt, cmd/server/main.mbt) |  |
| `endpoint.discovery_openid` | stable | **implemented-unverified** | lib/actions/discovery.js; /.well-known/openid-configuration | GET /.well-known/openid-configuration (config.mbt) | Member-for-member alignment with lib/actions/discovery.js for the implemented feature set; remaining differences are recorded in DIVERGENCES D-015. |
| `endpoint.discovery_oauth` | stable | **implemented-unverified** | lib/actions/discovery.js; /.well-known/oauth-authorization-server | GET /.well-known/oauth-authorization-server (same handler as openid-configuration) (cmd/server/main.mbt) | RFC 8414 metadata route served by the reference host from the same metadata document upstream uses, with the Open CORS profile shared with openid-configuration. |
| `endpoint.registration` | stable | **implemented-unverified** | lib/actions/registration.js | POST /register, GET/PUT/DELETE /register/:id (cmd/server/registration.mbt) |  |
| `endpoint.revocation` | stable | **implemented-unverified** | lib/actions/revocation.js | POST /revoke (flow.mbt, cmd/server/main.mbt) | The endpoint applies upstream's client CORS profile: POST preflight, WWW-Authenticate exposed, and the Origin checked against the client's redirect origins. |
| `endpoint.introspection` | stable | **implemented-unverified** | lib/actions/introspection.js | POST /introspect with Accept-negotiated RFC 9701 JWT responses (flow.mbt, introspection.mbt, cmd/server/main.mbt) |  |
| `endpoint.par` | stable | **implemented-unverified** | lib/actions/authorization/pushed_authorization_requests.js | POST /par (par.mbt, cmd/server/main.mbt) |  |
| `endpoint.device_authorization` | stable | **implemented-unverified** | lib/actions/authorization/device.js | POST /device_authorization, GET/POST /device (device.mbt, cmd/server/main.mbt) |  |
| `endpoint.backchannel_authentication` | stable | **implemented-unverified** | lib/actions/authorization/ciba.js | POST /bc-authorize (ciba.mbt, cmd/server/main.mbt) |  |
| `endpoint.end_session` | stable | **implemented-unverified** | lib/actions/end_session.js | GET /session/end, POST /session/end/confirm, GET /session/end/success (flow.mbt, cmd/server/main.mbt, cmd/server/logout.mbt) | The endpoint now serves the upstream three-step flow: GET end_session validates and renders the confirmation form, POST /session/end/confirm performs the logout and redirects 303, and GET /session/end/success renders the post-logout page. Logged-out requests auto-submit the confirmation form. |
| `endpoint.credential` | experimental | **implemented-unverified** | lib/actions/credential.js; /.well-known/openid-credential-issuer | POST /credential, /.well-known/openid-credential-issuer (vci.mbt, cmd/server/main.mbt) |  |
| `endpoint.challenge` | experimental | **missing** | lib/actions/challenge.js (attestClientAuth or openid4vci) |  |  |
| `endpoint.interaction_dev` | stable | **implemented-unverified** | lib/actions/interaction.js (/interaction/:uid render/submit/abort) | GET/POST /interaction/:uid, GET /interaction/:uid/abort (flow.mbt, cmd/server/main.mbt) | Supports render, submit (login or consent) and abort for browser-bound interactions; the login step asks for the local account password. |

## grant

| id | class | status | upstream | MoonOIDC | gap |
| --- | --- | --- | --- | --- | --- |
| `grant.authorization_code` | stable | **implemented-unverified** | lib/actions/grants/authorization_code.js | AuthorizationServer::exchange (flow.mbt) |  |
| `grant.refresh_token` | stable | **implemented-unverified** | lib/actions/grants/refresh_token.js | AuthorizationServer::refresh with Provider::rotate_refresh_token (flow.mbt, refresh_rotation.mbt) | The default rotation policy and the ttl.RefreshToken expiry preservation follow upstream defaults.js and grants/refresh_token.js (D-017); a configured policy replaces the default, and a declined rotation neither spends nor replaces the presented token. |
| `grant.client_credentials` | stable | **implemented-unverified** | lib/actions/grants/client_credentials.js | client_credentials (flow.mbt) |  |
| `grant.device_code` | stable | **implemented-unverified** | lib/actions/grants/device_code.js | device_code grant (device.mbt) |  |
| `grant.ciba` | stable | **implemented-unverified** | lib/actions/grants/ciba.js | ciba grant (ciba.mbt) |  |
| `grant.pre_authorized_code` | experimental | **implemented-unverified** | lib/actions/grants/pre_authorized_code.js | pre_authorized_code grant (vci.mbt) |  |

## response_mode

| id | class | status | upstream | MoonOIDC | gap |
| --- | --- | --- | --- | --- | --- |
| `response_mode.query` | stable | **implemented-unverified** | lib/response_modes/index.js | query (authorization.mbt) |  |
| `response_mode.fragment` | stable | **implemented-unverified** | lib/response_modes/index.js | fragment (authorization.mbt) |  |
| `response_mode.form_post` | stable | **implemented-unverified** | lib/response_modes/index.js | form_post (authorization.mbt) |  |
| `response_mode.jwt` | stable | **partial** | lib/response_modes/jwt.js (jwt, query.jwt, fragment.jwt, form_post.jwt) | jwt, query.jwt, fragment.jwt, form_post.jwt, web_message.jwt (authorization.mbt, flow.mbt) | All qualified jwt modes and bare `jwt` exist, including JARM error sealing and web_message.jwt; client signing metadata (`authorization_signed_response_alg`) is still not enforced. |
| `response_mode.web_message` | experimental | **implemented-unverified** | lib/response_modes/index.js#webMessage | web_message and web_message.jwt response modes (authorization.mbt, flow.mbt, cmd/server/main.mbt) |  |

## response_type

| id | class | status | upstream | MoonOIDC | gap |
| --- | --- | --- | --- | --- | --- |
| `response_type.code` | stable | **implemented-unverified** | lib/helpers/defaults.js#responseTypes | code (authorization.mbt) |  |
| `response_type.code_id_token` | stable | **implemented-unverified** | lib/helpers/defaults.js#responseTypes | code id_token (+ token variants) (authorization.mbt, flow.mbt) |  |
| `response_type.id_token` | stable | **implemented-unverified** | lib/helpers/defaults.js#responseTypes includes 'id_token' | response_type=id_token (and id_token token), nonce required, fragment default (authorization.mbt, flow.mbt) | Implicit ID Token without a code: delivered in the fragment by default, nonce required (OIDC Core 3.2.2.1), no c_hash when no code is issued, at_hash when an access token accompanies it. |
| `response_type.none` | stable | **implemented-unverified** | lib/helpers/defaults.js#responseTypes includes 'none' | response_type=none (must stand alone; state only) (authorization.mbt, flow.mbt) | Authorization-only response: `none` stands alone and the response carries state (and session_state when a session exists) with no code or token. |

## model

| id | class | status | upstream | MoonOIDC | gap |
| --- | --- | --- | --- | --- | --- |
| `model.Client` | stable | **partial** | lib/models/client.js | Client struct + Provider registry + Client::extra_metadata + subject_type/sector_identifier_uri/sector_identifier (config.mbt, registration.mbt, extra_client_metadata.mbt, pairwise.mbt) | A typed Client covers the metadata this implementation uses; deployment-listed extra properties live in Client::extra_metadata (extraClientMetadata, D-018), and subject_type, sector_identifier_uri and the derived sector_identifier implement pairwise subjects (D-019). The full upstream metadata surface (request_object_signing_alg, userinfo_*, tls_*, etc.) is not modelled. |
| `model.Session` | stable | **implemented-unverified** | lib/models/session.js | Session record + session store keys (flow.mbt, store.mbt) |  |
| `model.Grant` | stable | **partial** | lib/models/grant.js | CodeGrant/RefreshGrant records (flow.mbt) | Per-artefact records instead of a generic Grant model; no grant-level token inventory or revoke-by-grant API. |
| `model.Interaction` | stable | **implemented-unverified** | lib/models/interaction.js | pending interaction record (flow.mbt) |  |
| `model.AccessToken` | stable | **implemented-unverified** | lib/models/access_token.js | issued JWT + store record (flow.mbt) |  |
| `model.RefreshToken` | stable | **implemented-unverified** | lib/models/refresh_token.js | RefreshGrant with iat/iiat/rotations + rotation family (flow.mbt, refresh_rotation.mbt) | RefreshGrant records issued_at, initial_issued_at and rotations so total_lifetime and ttl_percentage_passed agree with upstream; replaying a rotated token revokes the family. |
| `model.AuthorizationCode` | stable | **implemented-unverified** | lib/models/authorization_code.js | CodeTicket/CodeGrant (flow.mbt) |  |
| `model.DeviceCode` | stable | **implemented-unverified** | lib/models/device_code.js | device record (device.mbt) |  |
| `model.BackchannelAuthenticationRequest` | stable | **implemented-unverified** | lib/models/backchannel_authentication_request.js | ciba request record (ciba.mbt) |  |
| `model.PushedAuthorizationRequest` | stable | **implemented-unverified** | lib/models/pushed_authorization_request.js | par request store record (par.mbt) |  |
| `model.ReplayDetection` | stable | **implemented-unverified** | lib/models/replay_detection.js | jti/dpop replay store keys (client_auth.mbt, dpop.mbt) |  |
| `model.RegistrationAccessToken` | stable | **partial** | lib/models/registration_access_token.js | token_hash on the dynamic record (registration.mbt) | Hashed token stored with the client record; no separate model, no rotation semantics. |
| `model.InitialAccessToken` | stable | **partial** | lib/models/initial_access_token.js | MOON_OIDC_INITIAL_ACCESS_TOKEN env check (cmd/server/registration.mbt) | A static bearer compared by the host; upstream stores initial access tokens as models with lifecycle. |
| `model.IdToken` | stable | **implemented-unverified** | lib/models/id_token.js | claims map + seal_id_token (flow.mbt) |  |
| `model.Claims` | stable | **partial** | lib/models/claims.js | AccountStore::claims + select_claims (account.mbt, claims.mbt) | Account claims come from the adapter; the scope->claims mapping table is ours, not upstream's claims configuration. |
| `model.ResourceServer` | stable | **partial** | lib/models/resource_server.js | resources string list (config.mbt) | Resource identifiers are configured as strings without per-resource scope/ttl/format metadata. |
| `model.PreAuthorizedCode` | experimental | **implemented-unverified** | lib/models/pre_authorized_code.js | pre-authorized code record (vci.mbt) |  |

## adapter

| id | class | status | upstream | MoonOIDC | gap |
| --- | --- | --- | --- | --- | --- |
| `adapter.contract` | stable | **partial** | lib/adapters/memory_adapter.js; docs/README adapter contract | Store port: get/put/delete/take/list + memory/journal/cached adapters (store.mbt) | The port is synchronous and key-based; upstream adapters also expose model-level upsert/consume/find with per-model keys and TTL. |
| `adapter.grant_revocation` | stable | **partial** | lib/models/grant.js#revoke; grant.revoked event | revoke_family + revoke family keys (flow.mbt) | Family revocation exists; there is no adapter-level grantId revocation cascade hook. |

## config

| id | class | status | upstream | MoonOIDC | gap |
| --- | --- | --- | --- | --- | --- |
| `config.clients` | stable | **partial** | defaults.js#clients | clients[] with client_id/redirect_uris/scopes/auth (config.mbt, config_file.mbt) | Static clients are supported with a smaller metadata surface than upstream's ClientMetadata. |
| `config.clientDefaults` | stable | **partial** | defaults.js#clientDefaults | implicit per-client defaults (config.mbt) | Defaults are hardcoded (auth method, response type, alg) rather than configured globally. |
| `config.ttl` | stable | **implemented-unverified** | defaults.js#ttl (11 artifact TTLs, functions allowed) | Ttl::default/new, Provider::new(ttl~), config key "ttl" (ttl.mbt, config.mbt, config_file.mbt) | All eleven artifacts use the upstream defaults (access and ID tokens 3600s, code 60s, device/CIBA/pre-authorized/client-credentials 600s, refresh/session/grant 14 days, interaction 3600s) and each can be overridden by value in the configuration file or programmatically. On rotation the default RefreshTokenTTL preserves the expiry for public clients and stops extending chains after one year (D-017). |
| `config.rotateRefreshToken` | stable | **implemented-unverified** | defaults.js#rotateRefreshToken; lib/actions/grants/refresh_token.js | RefreshTokenFacts, default_rotate_refresh_token, Provider::new(rotate_refresh_token~), config key "rotate_refresh_token" (refresh_rotation.mbt, config.mbt, config_file.mbt, flow.mbt) | Boolean or (RefreshTokenFacts) -> Bool policy with the upstream default: public sender-unconstrained tokens rotate on every use, chains older than one year stop rotating, other tokens rotate once 70% of their lifetime passed. |
| `config.routes` | stable | **implemented-unverified** | defaults.js#routes | Routes::default/new, Provider::new(routes~), config key "routes" (routes.mbt, config.mbt, config_file.mbt, cmd/server/main.mbt) | All fourteen routes default to the upstream paths (/auth, /token, /me, /reg, /session/end, /token/introspection, /token/revocation, /device/auth, /device, /backchannel, /request, /credential, /jwks, /challenge). Discovery metadata and host dispatch both read the same table, and a route must be an absolute path with no duplicate. The demo configuration, Python client scripts, demo RP and README all use the upstream paths. |
| `config.pkce` | stable | **implemented-unverified** | defaults.js#pkce.required (boolean or callback) | Provider::new(pkce_required~); default = public clients or FAPI (authorization.mbt, flow.mbt, config.mbt) | The default policy now matches upstream (public clients and FAPI must use PKCE, confidential clients may omit it) and a deployment can replace it with a `(Client) -> Bool` callback. Codes issued without a challenge are exchanged without a verifier. |
| `config.clientBasedCORS` | stable | **partial** | lib/helpers/defaults.js#clientBasedCORS; lib/shared/cors.js | cors_origin_allowed + per-endpoint CORS profiles (cmd/server/main.mbt) | The reference host applies upstream's CORS table and the default clientBasedCORS rule (Origin must match one of the client's redirect origins; null refused) on every client-based endpoint, before grant side effects. |
| `config.acrValues` | stable | **partial** | defaults.js#acrValues | Provider::new(acr_values~) + config key acr_values; discovery acr_values_supported (config.mbt, config_file.mbt) | Supported values are configurable and published as acr_values_supported when non-empty. |
| `config.claims` | stable | **partial** | defaults.js#claims (per-scope claim mapping) | adapter-defined claims per scope (account.mbt) | The scope->claims mapping lives in the account adapter, not in configuration. |
| `config.adapter` | stable | **implemented-unverified** | defaults.js#adapter | store~ argument on AuthorizationServer::new (store.mbt) | Injected programmatically rather than through a configuration file. |
| `config.cookies` | stable | **implemented-unverified** | defaults.js#cookies (names, long/short secrets, domain, sameSite) | Provider::new(cookies~) + config key cookies; Provider::cookie_name / cookies; host names and attributes (cookies.mbt, config.mbt, config_file.mbt, cmd/server/main.mbt) | Cookies carries the session, interaction and resume names plus long/short httpOnly and sameSite options (upstream names _session/_interaction/_interaction_resume with HttpOnly and SameSite=Lax). Provider::cookie_name resolves a kind and Provider::cookies exposes the options; the configuration file accepts names/long/short and refuses invalid names, SameSite values and signed-cookie keys. The host names and clears the session cookie with the configured name and attributes. |
| `config.discovery` | stable | **implemented-unverified** | defaults.js#discovery (custom metadata merging) | Provider::new(discovery~) + config key discovery; metadata() merges extra members without overriding derived ones (config.mbt, config_file.mbt) |  |
| `config.extraParams` | stable | **missing** | defaults.js#extraParams |  |  |
| `config.features` | stable | **implemented-unverified** | defaults.js#features (per-feature enable/disable) | Features + Provider::new(features~) + config key "features"; host dispatch and discovery honour the switches (features.mbt, config.mbt, config_file.mbt, cmd/server/main.mbt) | Thirteen switches gate the features MoonOIDC implements (userinfo, introspection, revocation, deviceFlow, ciba, pushedAuthorizationRequests, registration, registrationManagement, rpInitiatedLogout, backchannelLogout, jwtUserinfo, jwtIntrospection, webMessageResponseMode). Disabling one unmounts its route, drops its discovery member, and drops the grant types that depend on it. jwtUserinfo/jwtIntrospection depend on userinfo/introspection; turning a parent off also turns an unnamed dependent switch off. Config accepts both upstream shapes (boolean or {enabled: boolean}); unknown names and impossible combinations are refused. Defaults are all-on rather than upstream's opt-in defaults (recorded as D-012). |
| `config.formats` | stable | **missing** | defaults.js#formats (jwt/opaque per token type) | JWT access tokens only (flow.mbt) |  |
| `config.jwks` | stable | **partial** | defaults.js#jwks (inline keys or {keys:...} path) | data/keys.json, data/enc.json, data/enc-ec.json (keystore.mbt, cmd/server/main.mbt) | Keys are loaded from host-managed files with rotation; upstream takes jwks in configuration. |
| `config.scopes` | stable | **partial** | defaults.js#scopes (global scope registry) | union of client scopes (config.mbt) | Scopes are derived from clients; there is no global registry or per-scope claim mapping in configuration. |
| `config.subjectTypes` | stable | **implemented-unverified** | defaults.js#subjectTypes, #pairwiseIdentifier; configuration.js#checkSubjectTypes; helpers/sector_identifier.js | Provider::new(subject_types~, pairwise_identifier~), config keys subject_types / pairwise_identifier, Client::subject_type/sector_identifier_uri/sector_identifier, parse_client_registration(subject_types~) (config.mbt, config_file.mbt, registration.mbt, pairwise.mbt, flow.mbt) | subjectTypes defaults to public and accepts non-empty public/pairwise sets; pairwiseIdentifier is a PairwiseIdentifier callback (loaded from config as a salted SHA-256 derivation); pairwise clients derive a sector identifier and see the derived sub in ID Tokens, UserInfo, introspection, AccessToken JWT, logout and credentials; registration validates subject_type, sector docs and backend-grant restrictions. |
| `config.responseTypes` | stable | **implemented-unverified** | defaults.js#responseTypes; configuration.js#checkResponseTypes; lib/actions/authorization/response_parameters.js#checkResponseType | Provider::new(response_types~), response_types configuration key, per-client response_types metadata (config.mbt, config_file.mbt, authorization.mbt, registration.mbt) | Defaults to upstream's four (code id_token, code, id_token, none); values are canonicalized like checkResponseTypes; implicit-token response types are opt-in, add the implicit grant to discovery and are accepted by authorize only when configured. Client metadata response_types is a subset of the configured set and is enforced at authorize and registration. |
| `config.clientAuthMethods` | stable | **partial** | defaults.js#clientAuthMethods | 6 methods incl. tls_client_auth (client_auth.mbt) | tls_client_auth is proxy-header only; the set is not configurable. Discovery lists token_endpoint_auth_signing_alg_values_supported only for the JWT methods in use (HS256 with client_secret_jwt, RS256 with private_key_jwt), matching configuration.js#checkClientAuthMethods. |
| `config.extraClientMetadata` | stable | **implemented-unverified** | defaults.js#extraClientMetadata (properties + validator); lib/helpers/client_schema.js#processCustomMetadata, ensureStripUnrecognized | ExtraClientMetadata, ClientMetadataSource, ClientMetadataValidator, Provider::new(extra_client_metadata~), config key "extra_client_metadata", Client::extra_metadata (extra_client_metadata.mbt, config.mbt, config_file.mbt, registration.mbt, cmd/server/registration.mbt) | Listed properties are kept verbatim on the client and echoed by registration responses; the validator runs once per listed property for configured, registered and updated clients; unlisted properties are stripped. |
| `config.interactions` | stable | **partial** | defaults.js#interactions (policy, url, cookies) | interaction_checks~ array (interaction.mbt) | Checks are injectable programmatically, but there is no per-prompt policy object, no interaction URL and no cookie policy. |
| `config.enabledJWA` | stable | **missing** | defaults.js#enabledJWA (per-purpose algorithm allow-lists) | fixed algorithm sets (config.mbt) | Algorithms are hardcoded (RS256 ID/access tokens, ES256/RS256/PS256 DPoP, RSA-OAEP/A256GCM JWE). |
| `config.clockTolerance` | stable | **partial** | defaults.js#clockTolerance (15s) | fixed skew windows (client_auth.mbt, request_object.mbt) | Skew is hardcoded per check rather than configured once. |
| `config.conformIdTokenClaims` | stable | **implemented-unverified** | defaults.js#conformIdTokenClaims (true) | Provider::conform_id_token_claims (default true); scope claims included in ID Token per upstream rules (config.mbt, config_file.mbt, flow.mbt, device.mbt) | With true, claims requested through scope stay in UserInfo unless the response_type is id_token, the token targets a resource, or UserInfo is disabled; with false every ID Token includes the scope claims. Applies to code exchange, refresh, device and front-channel ID Tokens. Claim-parameter (OIDC Core 5.5) filtering remains our own simplified implementation. |
| `config.allowOmittingSingleRegisteredRedirectUri` | stable | **implemented-unverified** | defaults.js#allowOmittingSingleRegisteredRedirectUri (true) | Provider::allow_omitting_single_registered_redirect_uri (default true); inferred at authorization, optional at token endpoint after PKCE (authorization.mbt, flow.mbt, config.mbt, config_file.mbt) |  |
| `config.acceptQueryParamAccessTokens` | stable | **implemented-unverified** | defaults.js#acceptQueryParamAccessTokens (false) | Provider::accept_query_param_access_tokens (default false); UserInfo query token honoured when enabled (config.mbt, config_file.mbt, cmd/server/main.mbt) | The option is threaded into the host's UserInfo query parser; default false keeps ignoring query access tokens. |
| `config.enableHttpPostMethods` | stable | **implemented-unverified** | defaults.js#enableHttpPostMethods (false); configuration.js#checkPostMethods | Provider::enable_http_post_methods (default false); config key enable_http_post_methods; POST /auth and POST /session/end when on (config.mbt, config_file.mbt, cmd/server/main.mbt) |  |
| `config.fetch` | stable | **partial** | defaults.js#fetch, fetchResponseBodyLimits | host-side jwks_uri/sector fetch with size limit (registration.mbt) | Fetching exists only for registration documents and is host-injected; there is no configurable fetch or generic limits. |

## api

| id | class | status | upstream | MoonOIDC | gap |
| --- | --- | --- | --- | --- | --- |
| `api.registerGrantType` | stable | **missing** | types/provider.d.ts#registerGrantType |  | Grant types are a closed enum in the engine; there is no extension point. |
| `api.registerResponseMode` | stable | **missing** | types/provider.d.ts#registerResponseMode |  |  |
| `api.interactionDetails_result_finished` | stable | **partial** | types/provider.d.ts#interactionDetails / interactionResult / interactionFinished | begin/login/approve/abort primitives + interaction_details/interaction_reasons (flow.mbt) | interaction_details and abort_interaction expose a read model and denial for hosts, but there is still no mergeWithLastSubmission or generic 'finished' continuation object. |
| `api.backchannelResult` | stable | **partial** | types/provider.d.ts#backchannelResult | ciba_approve (ciba.mbt) | Approving/denying exists; acr/amr/authTime/sessionUid/rar options are not modelled. |
| `api.urlFor_routeNames` | stable | **partial** | types/provider.d.ts#urlFor / pathFor / cookieName | Provider::path_for / Provider::url_for over configured routes (interaction routes take uid) (config.mbt, routes.mbt) | Endpoint lookups follow the configured Routes table and include interaction/submit/abort with a uid; there is no cookieName helper yet. |
| `api.entities` | stable | **missing** | types/index.d.ts entity classes + Provider entity getters |  | No model classes are exposed; states are records inside the engine. |
| `api.events` | stable | **partial** | types/events.js (model lifecycle, endpoint errors, interaction/session) | Provider::on / off / emit listeners with JSON payloads; observe~ callback for string names (events.mbt, config.mbt, flow.mbt) | Provider::on registers a listener per event and Provider::emit delivers a JSON payload (including the event name); listeners can be removed with Provider::off. The observe port keeps its one-string signature. Events are still dispatched as JSON rather than typed model objects, and upstream's full ~50-event matrix including endpoint error events is not yet emitted. |
| `api.store_port` | custom | **partial** | lib/adapters/memory_adapter.js | Store with memory/journal/cached adapters + Journal replay (store.mbt) | A MoonBit-native port equal in spirit to an Adapter, with a documented gap list in adapter.contract. |
| `api.sign_callback` | custom | **implemented-unverified** | externalSigningSupport experiment (upstream can also sign internally via jose) | sign~ injected by the host (flow.mbt) | The engine never holds signing keys; the host supplies the signer. This is a custom equivalent of external signing. |
| `api.accounts_adapter` | stable | **implemented-unverified** | Account adapter (findAccount), claims callback | AccountStore with claims(subject, scopes) (account.mbt) |  |

## event

| id | class | status | upstream | MoonOIDC | gap |
| --- | --- | --- | --- | --- | --- |
| `event.model_lifecycle` | stable | **implemented-unverified** | types/events.js: access_token.*, authorization_code.*, refresh_token.*, grant.*, device_code.*, interaction.*, session.*, replay_detection.* | Provider::on listeners receive upstream lifecycle event names with JSON payloads (authorization_code.*, access_token.*, refresh_token.*, session.*, interaction.*, device_code.*, replay_detection.*, grant.revoked) (events.mbt, config.mbt, flow.mbt, device.mbt) | The engine reports code issuance/consumption, access and refresh token issuance/consumption, session issuance/destruction, interaction started/ended, grant revocation, device-code saved/consumed/destroyed and replay_detection.saved using upstream names. Listeners registered through Provider::on receive a JSON payload with the event name and model identifiers; the observe port still receives the string name. |
| `event.endpoint_errors` | stable | **partial** | types/events.js: authorization.error, grant.error, introspection.error, registration_*.error, end_session*.error, jwks.error, discovery.error, device_authorization.error | host metric oauth.error.<code>; Provider::on listener API exists (cmd/server/main.mbt, config.mbt) | The reference host counts errors for metrics, and Provider::on now provides listener registration, but the library still emits no per-endpoint error events (authorization.error, grant.error, introspection.error, registration_*.error, end_session*.error, jwks.error, discovery.error, device_authorization.error). |
| `event.interaction_session` | stable | **implemented-unverified** | types/events.js: interaction.started/ended, backchannel.success/error, end_session.success | interaction.started/ended, session.saved/destroyed, end_session.success, backchannel.success/error (flow.mbt, cmd/server/main.mbt, cmd/server/session_hint.mbt) | All five event names upstream defines for this group are recorded through the event counter, and interaction/session events also reach Provider::on listeners as JSON payloads; the observe port receives string names. |

## How this list is maintained

1. A behaviour is only `verified` when a differential scenario or a migrated upstream test records the comparison; see `docs/parity/DIVERGENCES.md` and `tests/differential/`.
2. Any observed behavioural difference gets an entry in `DIVERGENCES.md` with a minimal reproduction and a decision (fix, accept, or blocked).
3. Counts here are capability counts, not completion percentages.
