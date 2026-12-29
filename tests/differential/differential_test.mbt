// Differential scenarios at the engine boundary.
//
// Every expectation here comes from the fixed upstream baseline
// (oidc-provider@9.16.1, commit 6b5d64a), and the comment names the file it comes from.
// The scenarios are the first slice of the differential corpus: they run against
// MoonOIDC in this package, and the same logical steps can be replayed over HTTP against
// the upstream reference server by tests/differential/run.mbtx (which needs a server it
// is allowed to start).
//
// A failing test here means MoonOIDC and upstream disagree about a documented behaviour.

///|
/// A provider with one public client and one confidential client, both allowed the
/// same redirect URI, scopes and account.
fn differential_config() -> @oidc.AppConfig raise {
  let json =
    #|{
    #|  "allow_loopback_http": true,
    #|  "features": {"claimsParameter": true},
    #|  "formats": {"accessToken": "jwt"},
    #|  "clients": [
    #|    {
    #|      "client_id": "diff-web",
    #|      "token_endpoint_auth_method": "none",
    #|      "response_types": ["code", "code id_token", "id_token", "none"],
    #|      "redirect_uris": ["http://127.0.0.1:8099/callback"],
    #|      "grant_types": ["authorization_code", "refresh_token"],
    #|      "scopes": ["openid", "profile", "email", "offline_access"]
    #|    },
    #|    {
    #|      "client_id": "diff-confidential",
    #|      "redirect_uris": ["http://127.0.0.1:8099/confidential"],
    #|      "grant_types": ["authorization_code", "refresh_token"],
    #|      "scopes": ["openid", "profile", "offline_access"],
    #|      "token_endpoint_auth_method": "client_secret_basic",
    #|      "client_secret_hash": "pbkdf2-sha256$210000$8hfazXp1T3pSVQhza-zjSg$fnrjCcWkll_YjmoHofHXsWlz8kGhQOT8NRNgenYjkMQ"
    #|    }
    #|  ],
    #|  "users": [
    #|    {
    #|      "sub": "diff-user",
    #|      "username": "alice",
    #|      "password_hash": "pbkdf2-sha256$210000$VvsmiNFfFNET1MybwhGVfQ$oz4W3KXATMUMs9NUScuynDkGBkpwleLyB_f_r0-_PT8",
    #|      "name": "Alice (diff)",
    #|      "email": "alice@example.test",
    #|      "email_verified": true
    #|    }
    #|  ]
    #|}
  match @oidc.load_config(json, Some("https://id.example.com")) {
    Ok(config) => config
    Err(error) => fail("configuration refused: " + error.message())
  }
}

///|
/// An engine over that configuration whose tokens are readable claim sets.
fn differential_engine() -> @oidc.AuthorizationServer raise {
  let config = differential_config()
  let count = Ref(0)
  @oidc.AuthorizationServer::new(
    config.provider(),
    accounts=config.accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "diff-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// RFC 7636 appendix B pair.
let diff_verifier : String = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

///|
let diff_challenge : String = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

///|
/// An authorization request for the given client; a challenge is optional.
fn diff_request(
  client_id : String,
  redirect_uri : String,
  challenge : String?,
) -> @oidc.AuthorizationRequest {
  {
    client_id,
    redirect_uri,
    response_type: "code",
    response_mode: None,
    scope: "openid profile",
    code_challenge: challenge.unwrap_or(""),
    code_challenge_method: if challenge is Some(_) {
      "S256"
    } else {
      ""
    },
    state: Some("diff-state"),
    nonce: Some("diff-nonce"),
    prompt: None,
    max_age: None,
    acr_values: None,
    claims: None,
    resources: [],
    authorization_details: [],
    extra: Map([]),
  }
}

///|
/// Drive the code flow and return the code.
fn diff_code(
  engine : @oidc.AuthorizationServer,
  challenge : String,
) -> String raise {
  let request = diff_request(
    "diff-web",
    "http://127.0.0.1:8099/callback",
    Some(challenge),
  )
  let id = match engine.begin(request, "browser") {
    Ok(id) => id
    Err(error) => fail("authorization refused: " + error.error)
  }
  let response = engine
    .login(id, "browser", Some("diff-user"), consent=true)
    .unwrap()
  match response.parameter("code") {
    Some(code) => code
    None => fail("no authorization code")
  }
}

///|
/// Drive a code flow that is eligible for a refresh token: upstream's
/// `issueRefreshToken` default requires an `offline_access` grant that prompted
/// for consent (lib/helpers/defaults.js, lib/actions/authorization/scopes.js).
fn diff_offline_code(
  engine : @oidc.AuthorizationServer,
  client_id : String,
  redirect_uri : String,
  challenge : String?,
) -> String raise {
  let request = {
    ..diff_request(client_id, redirect_uri, challenge),
    scope: "openid profile offline_access",
    prompt: Some("consent"),
  }
  let id = match engine.begin(request, "browser") {
    Ok(id) => id
    Err(error) => fail("authorization refused: " + error.error)
  }
  let response = engine
    .login(id, "browser", Some("diff-user"), consent=true)
    .unwrap()
  match response.parameter("code") {
    Some(code) => code
    None => fail("no authorization code")
  }
}

///|
test "pkce is required for public clients but not for confidential ones" {
  // RFC 9700 2.1.1 and defaults.js#pkce.required: public clients must use PKCE, a
  // confidential client may omit it.
  let config = differential_config()
  let public_request = diff_request(
    "diff-web",
    "http://127.0.0.1:8099/callback",
    None,
  )
  assert_true(
    config.provider().validate_authorization(public_request)
    is Err({ error: "invalid_request", .. }),
  )
  let confidential_request = diff_request(
    "diff-confidential",
    "http://127.0.0.1:8099/confidential",
    None,
  )
  assert_true(
    config.provider().validate_authorization(confidential_request) is Ok(_),
  )
  // A challenge that is present is validated even when it was not required.
  let malformed = diff_request(
    "diff-confidential",
    "http://127.0.0.1:8099/confidential",
    Some("too-short"),
  )
  assert_true(
    config.provider().validate_authorization(malformed)
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "a code issued without a challenge is exchanged without a verifier" {
  // The counterpart of the policy above: the token endpoint must not demand a verifier
  // for a code that was issued without one.
  let engine = differential_engine()
  let request = diff_request(
    "diff-confidential",
    "http://127.0.0.1:8099/confidential",
    None,
  )
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("diff-user"), consent=true)
    .unwrap()
  let code = match response.parameter("code") {
    Some(code) => code
    None => fail("no authorization code")
  }
  let tokens = engine
    .exchange(
      code,
      "diff-confidential",
      "http://127.0.0.1:8099/confidential",
      "",
      client_secret=Some("demo-secret"),
    )
    .unwrap()
  assert_true(tokens is { "access_token": String(_), .. })
}

///|
test "a consumed code is invalid_grant" {
  // RFC 6749 4.1.2 / grants/authorization_code.js: a code is single use.
  let engine = differential_engine()
  let code = diff_code(engine, diff_challenge)
  let first = engine.exchange(
    code, "diff-web", "http://127.0.0.1:8099/callback", diff_verifier,
  )
  assert_true(first is Ok(_))
  let second = engine.exchange(
    code, "diff-web", "http://127.0.0.1:8099/callback", diff_verifier,
  )
  assert_true(second is Err({ error: "invalid_grant", .. }))
}

///|
test "a wrong verifier is invalid_grant and burns the code" {
  // RFC 7636 4.6 with grants/authorization_code.js: the code is consumed on failure.
  let engine = differential_engine()
  let code = diff_code(engine, diff_challenge)
  assert_true(
    engine.exchange(
      code, "diff-web", "http://127.0.0.1:8099/callback", "wrong-verifier-wrong-verifier-wrong-verifier-00",
    )
    is Err({ error: "invalid_grant", .. }),
  )
  // The code cannot be redeemed afterwards, even with the right verifier.
  assert_true(
    engine.exchange(
      code, "diff-web", "http://127.0.0.1:8099/callback", diff_verifier,
    )
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "refresh rotates, revokes on replay and refuses to widen the scope" {
  // grants/refresh_token.js: rotation, family revocation on reuse, scope narrowing only.
  let engine = differential_engine()
  let code = diff_offline_code(
    engine,
    "diff-web",
    "http://127.0.0.1:8099/callback",
    Some(diff_challenge),
  )
  let tokens = engine
    .exchange(code, "diff-web", "http://127.0.0.1:8099/callback", diff_verifier)
    .unwrap()
  let refresh = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("no refresh token")
  }
  let rotated = engine.refresh(refresh, "diff-web").unwrap()
  let next = match rotated {
    { "refresh_token": String(value), .. } => value
    _ => fail("no rotated refresh token")
  }
  assert_true(next != refresh)
  // Reuse of the spent token revokes the whole family.
  assert_true(
    engine.refresh(refresh, "diff-web") is Err({ error: "invalid_grant", .. }),
  )
  assert_true(
    engine.refresh(next, "diff-web") is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "refresh cannot widen the granted scope" {
  let engine = differential_engine()
  let code = diff_offline_code(
    engine,
    "diff-web",
    "http://127.0.0.1:8099/callback",
    Some(diff_challenge),
  )
  let tokens = engine
    .exchange(code, "diff-web", "http://127.0.0.1:8099/callback", diff_verifier)
    .unwrap()
  let refresh = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("no refresh token")
  }
  assert_true(
    engine.refresh(refresh, "diff-web", scope=Some("openid profile email"))
    is Err({ error: "invalid_scope", .. }),
  )
}

///|
test "a claims request reaches the ID Token" {
  // claimsParameter + OIDC Core 5.5: a named claim is included, `sub` cannot be replaced.
  let engine = differential_engine()
  let request = diff_request(
    "diff-web",
    "http://127.0.0.1:8099/callback",
    Some(diff_challenge),
  )
  let id = engine
    .begin(request, "browser", claims=Some("{\"id_token\":{\"name\":null}}"))
    .unwrap()
  let response = engine
    .login(id, "browser", Some("diff-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "diff-web", "http://127.0.0.1:8099/callback", diff_verifier)
    .unwrap()
  let id_token = match tokens {
    { "id_token": String(value), .. } => value
    _ => fail("no ID Token")
  }
  let claims = @json.parse(id_token) catch {
    _ => fail("the ID Token is not a claim set")
  }
  assert_true(claims is { "name": String("Alice (diff)"), .. })
  assert_true(claims is { "sub": String("diff-user"), .. })
}

///|
test "an id_token response type issues an ID Token and no code" {
  // OIDC Core 3.2.2.1 (implicit) and defaults.js#responseTypes: `id_token` delivers the
  // ID Token in the fragment, without a code and therefore without c_hash.
  let engine = differential_engine()
  let request = {
    ..diff_request("diff-web", "http://127.0.0.1:8099/callback", None),
    response_type: "id_token",
    nonce: Some("diff-nonce"),
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("diff-user"), consent=true)
    .unwrap()
  guard response.parameter("id_token") is Some(token) else {
    fail("expected an ID Token")
  }
  assert_true(response.parameter("code") is None)
  assert_eq(response.mode, "fragment")
  let claims = @json.parse(token) catch {
    _ => fail("the ID Token is not a claim set")
  }
  assert_true(
    claims is { "nonce": String("diff-nonce"), "sub": String("diff-user"), .. },
  )
  assert_false(claims is { "c_hash": String(_), .. })
}

///|
test "a none response type issues nothing but state" {
  // RFC 6749 3.1.2.1: `none` is used for authorization-only requests, typically with
  // prompt=none; no credential crosses the front channel.
  let engine = differential_engine()
  let request = {
    ..diff_request("diff-web", "http://127.0.0.1:8099/callback", None),
    response_type: "none",
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("diff-user"), consent=true)
    .unwrap()
  assert_eq(response.parameter("state"), Some("diff-state"))
  assert_true(response.parameter("code") is None)
  assert_true(response.parameter("id_token") is None)
  assert_true(response.parameter("access_token") is None)
  assert_eq(response.mode, "query")
}

///|
test "response type validation and metadata match the new set" {
  let config = differential_config()
  let none_combo = {
    ..diff_request("diff-web", "http://127.0.0.1:8099/callback", None),
    response_type: "code none",
  }
  assert_true(
    config.provider().validate_authorization(none_combo)
    is Err({ error: "unsupported_response_type", .. }),
  )
  let bare_token = {
    ..diff_request("diff-web", "http://127.0.0.1:8099/callback", None),
    response_type: "token",
  }
  assert_true(
    config.provider().validate_authorization(bare_token)
    is Err({ error: "unsupported_response_type", .. }),
  )
  // OIDC Core 3.2.2.1: nonce is required for an implicit ID Token.
  let without_nonce = {
    ..diff_request("diff-web", "http://127.0.0.1:8099/callback", None),
    response_type: "id_token",
    nonce: None,
  }
  assert_true(
    config.provider().validate_authorization(without_nonce)
    is Err({ error: "invalid_request", .. }),
  )
  // Upstream defaults.js#responseTypes: the code family plus id_token and none.
  let metadata = config.provider().metadata()
  guard metadata is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["response_types_supported"], [
    "code id_token", "code", "id_token", "none",
  ])
  // An implicit-token response type is not configured by default (RFC 9700):
  // upstream checkResponseType answers unsupported_response_type.
  assert_true(
    config
    .provider()
    .validate_authorization({
      ..diff_request(
        "diff-web",
        "http://127.0.0.1:8099/callback",
        Some(diff_challenge),
      ),
      response_type: "code token",
    })
    is Err({ error: "unsupported_response_type", .. }),
  )
}

///|
test "disabled features leave the discovery document and the grant list" {
  let features = @oidc.Features::new(
    base=@oidc.Features::all_enabled(),
    userinfo=Some(false),
    introspection=Some(false),
    revocation=Some(false),
    device_flow=Some(false),
    ciba=Some(false),
    pushed_authorization_requests=Some(false),
    registration=Some(false),
    registration_management=Some(false),
    rp_initiated_logout=Some(false),
  ).unwrap()
  let provider = @oidc.Provider::new(
    "https://id.example.com",
    [],
    features~,
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let metadata = provider.metadata()
  guard metadata is Object(fields) else { fail("expected metadata") }
  for
    name in [
      "userinfo_endpoint", "introspection_endpoint", "revocation_endpoint", "device_authorization_endpoint",
      "backchannel_authentication_endpoint", "pushed_authorization_request_endpoint",
      "registration_endpoint", "end_session_endpoint",
    ] {
    assert_false(fields.contains(name))
  }
  // The core endpoints stay.
  assert_true(fields.contains("authorization_endpoint"))
  assert_true(fields.contains("token_endpoint"))
  // Grant types follow: device_code and ciba disappear with their features.
  guard fields["grant_types_supported"] is Array(items) else {
    fail("expected grant_types_supported")
  }
  let grants : Array[String] = []
  for item in items {
    match item {
      String(value) => grants.push(value)
      _ => ()
    }
  }
  assert_false(grants.contains("urn:ietf:params:oauth:grant-type:device_code"))
  assert_false(grants.contains("urn:openid:params:grant-type:ciba"))
  assert_true(grants.contains("authorization_code"))
  // Registration management cannot be on without registration.
  assert_true(
    @oidc.Features::new(
      base=@oidc.Features::all_enabled(),
      registration=Some(false),
    )
    is Err(_),
  )
}

///|
/// The same logical configuration with the implicit-token response types
/// enabled (upstream configuration.responseTypes).
fn differential_hybrid_config() -> @oidc.AppConfig raise {
  let json = "{\"allow_loopback_http\": true, \"response_types\": [\"code\", \"code token\", \"code id_token token\"], \"clients\": [{\"client_id\": \"diff-web\", \"token_endpoint_auth_method\": \"none\", \"response_types\": [\"code\", \"code token\", \"code id_token token\"], \"redirect_uris\": [\"http://127.0.0.1:8099/callback\"], \"scopes\": [\"openid\", \"profile\", \"email\"]}], \"users\": [{\"sub\": \"diff-user\", \"username\": \"alice\", \"password_hash\": \"pbkdf2-sha256$210000$VvsmiNFfFNET1MybwhGVfQ$oz4W3KXATMUMs9NUScuynDkGBkpwleLyB_f_r0-_PT8\", \"name\": \"Alice (diff)\", \"email\": \"alice@example.test\", \"email_verified\": true}]}"
  match @oidc.load_config(json, Some("https://id.example.com")) {
    Ok(config) => config
    Err(error) => fail("configuration refused: " + error.message())
  }
}

///|
/// Upstream configuration.js#collectGrantTypes: `implicit` is advertised once
/// a configured response type asks for a front-channel access token.
test "an implicit-token response type works once the deployment configures it" {
  let provider = differential_hybrid_config().provider()
  let validated = provider
    .validate_authorization({
      ..diff_request(
        "diff-web",
        "http://127.0.0.1:8099/callback",
        Some(diff_challenge),
      ),
      response_type: "token code",
    })
    .unwrap()
  assert_eq(validated.response_type, "code token")
  guard provider.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["response_types_supported"], [
    "code", "code token", "code id_token token",
  ])
  guard fields.get("grant_types_supported") is Some(Array(grants)) else {
    fail("expected grant_types_supported")
  }
  assert_true(
    grants.any(item => {
      match item {
        String(name) => name == "implicit"
        _ => false
      }
    }),
  )
}

///|
/// An engine over the differential configuration with a clock the scenario can move.
fn differential_clock_engine(
  now : Ref[Int64],
) -> @oidc.AuthorizationServer raise {
  let config = differential_config()
  let count = Ref(0)
  @oidc.AuthorizationServer::new(
    config.provider(),
    accounts=config.accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "diff-clock-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// A confidential client the differential corpus knows the secret of.
fn diff_confidential_client() -> @oidc.Client {
  {
    client_id: "diff-conf",
    application_type: "web",
    client_name: None,
    grant_types: ["authorization_code", "refresh_token"],
    response_modes: [],
    default_max_age: None,
    redirect_uris: ["http://127.0.0.1:8099/confidential"],
    scopes: ["openid", "profile", "offline_access"],
    response_types: ["code"],
    subject_type: "public",
    sector_identifier_uri: None,
    sector_identifier: None,
    auth_method: @oidc.client_auth_basic,
    secret_hash: Some(
      @oidc.hash_password("diff-secret", b"0123456789abcdef", iterations=10_000),
    ),
    jwt_secret: None,
    jwks: [],
    tls_client_subject: None,
    backchannel_logout_uri: None,
    backchannel_logout_session_required: false,
    client_notification_endpoint: None,
    post_logout_redirect_uris: [],
    id_token_encrypted_response_alg: None,
    id_token_encrypted_response_enc: None,
    introspection_signed_response_alg: None,
    userinfo_signed_response_alg: None,
    userinfo_encrypted_response_alg: None,
    userinfo_encrypted_response_enc: None,
    introspection_encrypted_response_alg: None,
    introspection_encrypted_response_enc: None,
    authorization_signed_response_alg: None,
    authorization_encrypted_response_alg: None,
    authorization_encrypted_response_enc: None,
    request_object_signing_alg: None,
    require_signed_request_object: false,
    require_pushed_authorization_requests: false,
    request_object_encryption_alg: None,
    request_object_encryption_enc: None,
    dpop_bound_access_tokens: false,
    tls_client_certificate_bound_access_tokens: false,
    default_acr_values: [],
    require_auth_time: false,
    extra_metadata: Map([]),
    jose: @oidc.ClientJose::default(),
    tls_subject_selector: None,
    ciba: @oidc.CibaClient::default(),
  }
}

///|
fn diff_rotation_engine(now : Ref[Int64]) -> @oidc.AuthorizationServer raise {
  let provider = match
    @oidc.Provider::new(
      "https://id.example.com",
      [diff_confidential_client()],
      features=@oidc.Features::all_enabled(),
      formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
    ) {
    Ok(provider) => provider
    Err(error) => fail("configuration refused: " + error.message())
  }
  let count = Ref(0)
  @oidc.AuthorizationServer::new(
    provider,
    accounts=differential_config().accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "diff-rotation-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// Upstream defaults.js#rotateRefreshToken: a confidential client's token is
/// kept until 70% of its lifetime has passed, then rotates; the spent token is
/// a replay and revokes the family.
test "confidential refresh tokens rotate only once 70% of their lifetime passed" {
  let now = Ref(1000L)
  let engine = diff_rotation_engine(now)
  let code = diff_offline_code(
    engine,
    "diff-conf",
    "http://127.0.0.1:8099/confidential",
    None,
  )
  let tokens = engine
    .exchange(
      code,
      "diff-conf",
      "http://127.0.0.1:8099/confidential",
      "",
      client_secret=Some("diff-secret"),
    )
    .unwrap()
  let refresh = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("no refresh token")
  }
  let kept = engine
    .refresh(refresh, "diff-conf", client_secret=Some("diff-secret"))
    .unwrap()
  guard kept is { "refresh_token": String(same), .. } else {
    fail("no refresh token in the response")
  }
  assert_eq(same, refresh)
  now.val = 1000L + 69L * @oidc.refresh_lifetime / 100L
  let still_kept = engine
    .refresh(refresh, "diff-conf", client_secret=Some("diff-secret"))
    .unwrap()
  guard still_kept is { "refresh_token": String(same_again), .. } else {
    fail("no refresh token in the response")
  }
  assert_eq(same_again, refresh)
  now.val = 1000L + 70L * @oidc.refresh_lifetime / 100L
  let rotated = engine
    .refresh(refresh, "diff-conf", client_secret=Some("diff-secret"))
    .unwrap()
  guard rotated is { "refresh_token": String(next), .. } else {
    fail("no rotated refresh token")
  }
  assert_true(next != refresh)
  assert_true(
    engine.refresh(refresh, "diff-conf", client_secret=Some("diff-secret"))
    is Err({ error: "invalid_grant", .. }),
  )
  assert_true(
    engine.refresh(next, "diff-conf", client_secret=Some("diff-secret"))
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
/// Upstream defaults.js#rotateRefreshToken + ttl.RefreshToken: a public client
/// rotates on every use, but each rotated token keeps the chain's original
/// expiry, so rotation does not extend a browser chain's lifetime.
test "public refresh rotation keeps the chain expiry upstream's ttl preserves" {
  let now = Ref(1000L)
  let engine = differential_clock_engine(now)
  let code = diff_offline_code(
    engine,
    "diff-web",
    "http://127.0.0.1:8099/callback",
    Some(diff_challenge),
  )
  let tokens = engine
    .exchange(code, "diff-web", "http://127.0.0.1:8099/callback", diff_verifier)
    .unwrap()
  let refresh = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("no refresh token")
  }
  let first = engine.refresh(refresh, "diff-web").unwrap()
  guard first is { "refresh_token": String(next), .. } else {
    fail("no rotated refresh token")
  }
  assert_true(next != refresh)
  now.val = 1000L + @oidc.refresh_lifetime - 5L
  let second = engine.refresh(next, "diff-web").unwrap()
  guard second is { "refresh_token": String(last), .. } else {
    fail("no rotated refresh token")
  }
  assert_true(last != next)
  now.val = 1000L + @oidc.refresh_lifetime + 1L
  assert_true(
    engine.refresh(last, "diff-web") is Err({ error: "invalid_grant", .. }),
  )
}

///|
/// Upstream defaults.js#extraClientMetadata and client_schema.js#processCustomMetadata:
/// a metadata property the deployment lists is kept and echoed, and any other
/// custom property is stripped — for configured and registered clients alike.
test "extraClientMetadata keeps listed properties from configuration and registration" {
  let json =
    #|{
    #|  "issuer": "https://id.example.com",
    #|  "extra_client_metadata": { "properties": ["urn:example:client:tier"] },
    #|  "clients": [
    #|    {
    #|      "client_id": "diff-extra",
    #|      "token_endpoint_auth_method": "none",
    #|      "redirect_uris": ["http://127.0.0.1:8099/extra"],
    #|      "scopes": ["openid", "profile"],
    #|      "urn:example:client:tier": "corporate",
    #|      "urn:example:client:other": "ignored"
    #|    }
    #|  ],
    #|  "users": []
    #|}
  let config = match @oidc.load_config(json, Some("https://id.example.com")) {
    Ok(config) => config
    Err(error) => fail("configuration refused: " + error.message())
  }
  let provider = config.provider()
  guard provider.client("diff-extra") is Some(client) else {
    fail("expected the configured client")
  }
  assert_eq(
    client.extra_metadata.get("urn:example:client:tier"),
    Some(Json::string("corporate")),
  )
  assert_eq(client.extra_metadata.get("urn:example:client:other"), None)
  let registration : Json = {
    "redirect_uris": ["http://127.0.0.1:8099/registered"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile",
    "urn:example:client:tier": "corporate",
    "urn:example:client:other": "dropped",
  }
  let parsed = match
    @oidc.parse_client_registration(
      registration,
      "diff-registered",
      None,
      None,
      extra_client_metadata=provider.extra_client_metadata(),
    ) {
    Ok(parsed) => parsed
    Err(error) => fail("registration refused: " + error)
  }
  assert_eq(
    parsed.client.extra_metadata.get("urn:example:client:tier"),
    Some(Json::string("corporate")),
  )
  guard parsed.metadata is Object(fields) else {
    fail("expected registration metadata to be an object")
  }
  assert_eq(
    fields.get("urn:example:client:tier"),
    Some(Json::string("corporate")),
  )
  assert_eq(fields.get("urn:example:client:other"), None)
}

///|
/// Upstream defaults.js#subjectTypes / pairwiseIdentifier, helpers/sector_identifier.js,
/// client_schema.js#subject_type and individual pairwise call sites (ID Token,
/// UserInfo, introspection, AccessToken): a pairwise client gets a stable
/// per-sector identifier everywhere, a public client keeps the account id, and
/// registration requires a sector identifier when redirect hosts differ.
test "subjectTypes pairwise derives and applies per-sector identifiers" {
  let json =
    #|{
    #|  "issuer": "https://id.example.com",
    #|  "subject_types": ["public", "pairwise"],
    #|  "pairwise_identifier": { "salt": "diff-pepper" },
    #|  "formats": {"accessToken": "jwt"},
    #|  "clients": [
    #|    {
    #|      "client_id": "diff-public",
    #|      "token_endpoint_auth_method": "none",
    #|      "redirect_uris": ["http://127.0.0.1:8099/callback"],
    #|      "scopes": ["openid", "profile"]
    #|    },
    #|    {
    #|      "client_id": "diff-pairwise",
    #|      "token_endpoint_auth_method": "none",
    #|      "redirect_uris": ["https://pair.example/cb"],
    #|      "scopes": ["openid", "profile"],
    #|      "subject_type": "pairwise"
    #|    },
    #|    {
    #|      "client_id": "diff-pairwise-same-sector",
    #|      "token_endpoint_auth_method": "none",
    #|      "redirect_uris": ["https://pair.example/second"],
    #|      "scopes": ["openid"],
    #|      "subject_type": "pairwise"
    #|    },
    #|    {
    #|      "client_id": "diff-pairwise-other-sector",
    #|      "token_endpoint_auth_method": "none",
    #|      "redirect_uris": ["https://other.example/cb"],
    #|      "scopes": ["openid"],
    #|      "subject_type": "pairwise"
    #|    }
    #|  ],
    #|  "users": [
    #|    {
    #|      "sub": "diff-user",
    #|      "username": "alice",
    #|      "password_hash": "pbkdf2-sha256$210000$VvsmiNFfFNET1MybwhGVfQ$oz4W3KXATMUMs9NUScuynDkGBkpwleLyB_f_r0-_PT8",
    #|      "name": "Alice (diff)",
    #|      "email": "alice@example.test",
    #|      "email_verified": true
    #|    }
    #|  ]
    #|}
  let config = match @oidc.load_config(json, Some("https://id.example.com")) {
    Ok(config) => config
    Err(error) => fail("configuration refused: " + error.message())
  }
  let provider = config.provider()
  assert_eq(provider.subject_types(), ["public", "pairwise"])
  guard provider.metadata() is Object(metadata) else {
    fail("expected discovery object")
  }
  assert_eq(
    metadata.get("subject_types_supported"),
    Some(Json::array([Json::string("public"), Json::string("pairwise")])),
  )
  let count = Ref(0)
  let engine = @oidc.AuthorizationServer::new(
    provider,
    accounts=config.accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "diff-pairwise-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let request : @oidc.AuthorizationRequest = {
    client_id: "diff-pairwise",
    redirect_uri: "https://pair.example/cb",
    response_type: "code",
    response_mode: None,
    scope: "openid profile",
    code_challenge: diff_challenge,
    code_challenge_method: "S256",
    state: Some("diff-state"),
    nonce: Some("diff-nonce"),
    prompt: None,
    max_age: None,
    acr_values: None,
    claims: None,
    resources: [],
    authorization_details: [],
    extra: Map([]),
  }
  let interaction = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(interaction, "browser", Some("diff-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "diff-pairwise", "https://pair.example/cb", diff_verifier)
    .unwrap()
  let id_token = match tokens {
    { "id_token": String(value), .. } => value
    _ => fail("expected an ID token")
  }
  let id_claims = match
    (@json.parse(id_token) catch { _ => fail("bad ID token") }) {
    Object(fields) => fields
    _ => fail("expected ID token claims")
  }
  let pairwise_sub = match id_claims.get("sub") {
    Some(String(value)) => value
    _ => fail("expected ID token sub")
  }
  let expected_sub = provider.subject_identifier(
    provider.client("diff-pairwise").unwrap(),
    "diff-user",
  )
  assert_eq(pairwise_sub, expected_sub)
  assert_true(pairwise_sub != "diff-user")
  assert_eq(pairwise_sub.length(), 64)
  let same_sector = provider.subject_identifier(
    provider.client("diff-pairwise-same-sector").unwrap(),
    "diff-user",
  )
  let other_sector = provider.subject_identifier(
    provider.client("diff-pairwise-other-sector").unwrap(),
    "diff-user",
  )
  assert_eq(same_sector, pairwise_sub)
  assert_true(other_sector != pairwise_sub)
  let access_token = match tokens {
    { "access_token": String(value), .. } => value
    _ => fail("expected an access token")
  }
  let access_claims = match
    (@json.parse(access_token) catch { _ => fail("bad access token") }) {
    Object(fields) => fields
    _ => fail("expected access token claims")
  }
  assert_eq(access_claims.get("sub"), Some(Json::string(pairwise_sub)))
  guard engine.userinfo(access_token) is Ok(userinfo) else {
    fail("userinfo refused the token")
  }
  guard userinfo is Object(userinfo_fields) else {
    fail("expected userinfo object")
  }
  assert_eq(userinfo_fields.get("sub"), Some(Json::string(pairwise_sub)))
  guard engine.introspect(access_token, "diff-pairwise")
    is { "active": True, "sub": String(introspected), .. } else {
    fail("expected active introspection")
  }
  assert_eq(introspected, pairwise_sub)
  // The public client still sees the account id.
  let public_client = provider.client("diff-public").unwrap()
  assert_eq(
    provider.subject_identifier(public_client, "diff-user"),
    "diff-user",
  )
  // Registration: a sector document satisfies the pairwise requirement, and
  // the parsed client carries the derived sector.
  let registration : Json = {
    "redirect_uris": ["https://pair.example/cb"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile",
    "subject_type": "pairwise",
    "sector_identifier_uri": "https://pair.example/sector",
  }
  let documents : Map[String, String] = {
    "https://pair.example/sector": "[\"https://pair.example/cb\"]",
  }
  let parsed = match
    @oidc.parse_client_registration(
      registration,
      "diff-pairwise-registered",
      None,
      None,
      documents~,
      subject_types=provider.subject_types(),
    ) {
    Ok(parsed) => parsed
    Err(error) => fail("registration refused: " + error)
  }
  assert_eq(parsed.client.subject_type, "pairwise")
  assert_eq(parsed.client.sector_identifier, Some("pair.example"))
  guard parsed.metadata is Object(registration_fields) else {
    fail("expected registration metadata object")
  }
  assert_eq(
    registration_fields.get("subject_type"),
    Some(Json::string("pairwise")),
  )
  assert_eq(
    registration_fields.get("sector_identifier_uri"),
    Some(Json::string("https://pair.example/sector")),
  )
  let no_sector : Json = {
    "redirect_uris": ["https://one.example/cb", "https://two.example/cb"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "subject_type": "pairwise",
  }
  assert_true(
    @oidc.parse_client_registration(
      no_sector,
      "diff-pairwise-no-sector",
      None,
      None,
      subject_types=["public", "pairwise"],
    )
    is Err("sector_identifier_uri is mandatory property"),
  )
}
