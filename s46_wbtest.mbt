///|
/// S46: signed and encrypted UserInfo responses (OIDC Core 5.3.2,
/// `features.jwtUserinfo`), the RFC 9701 introspection JWT shape, and the
/// upstream configuration switches for redirect URI omission, query access
/// tokens and ID Token claim conformance.

///|
fn s46_engine(provider : Provider) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s46-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
fn s46_access_token(engine : AuthorizationServer) -> String raise {
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  match tokens {
    { "access_token": String(access), .. } => access
    _ => fail("expected an access token")
  }
}

///|
fn s46_exchange_tokens(engine : AuthorizationServer) -> Map[String, Json] raise {
  let code = issue_refreshable_code(engine)
  match
    engine.exchange(code, "demo-web", valid_request().redirect_uri, verifier) {
    Ok(Json::Object(fields)) => fields
    _ => fail("expected a token response")
  }
}

///|
test "jwtUserinfo signs the UserInfo response and advertises its algorithms" {
  let client = { ..demo_client(), userinfo_signed_response_alg: Some("RS256"), }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard provider.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["userinfo_signing_alg_values_supported"], [
    "RS256", "PS256", "ES256", "Ed25519", "EdDSA",
  ])
  assert_true(fields.contains("userinfo_encryption_alg_values_supported"))
  assert_true(fields.contains("userinfo_encryption_enc_values_supported"))
  let engine = s46_engine(provider)
  let access = s46_access_token(engine)
  // The plain API still returns the OIDC claims object.
  assert_true(
    engine.userinfo(access).unwrap()
    is { "sub": String("demo-user"), "name": String("Alice (test)"), .. },
  )
  let jwt = match engine.userinfo_response(access).unwrap() {
    Jwt(jwt) => jwt
    Plain(_) => fail("expected a signed UserInfo response")
  }
  // This engine's signer serializes claims; a real host produces a compact JWT
  // from the same claim set: the UserInfo claims plus iss/aud/iat/exp.
  guard @json.parse(jwt)
    is {
      "sub": String("demo-user"),
      "name": String("Alice (test)"),
      "iss": String("https://id.example.com"),
      "aud": String("demo-web"),
      "iat": Number(iat, ..),
      "exp": Number(exp, ..),
      ..
    } else {
    fail("expected signed UserInfo claims")
  }
  assert_eq(iat.to_int64(), 1000L)
  assert_true(exp.to_int64() > 1000L)
}

///|
test "jwtUserinfo encryption seals the signed response to the client key" {
  let record = generate_key("userinfo-enc-1", 1000L)
  let jwk : Jwk = { kid: record.kid, n: record.n, e: record.e, }
  let client = {
    ..demo_client(),
    jwks: [jwk],
    userinfo_signed_response_alg: Some("RS256"),
    userinfo_encrypted_response_alg: Some("RSA-OAEP-256"),
    userinfo_encrypted_response_enc: Some("A256GCM"),
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = s46_engine(provider)
  let access = s46_access_token(engine)
  let jwt = match engine.userinfo_response(access).unwrap() {
    Jwt(jwt) => jwt
    Plain(_) => fail("expected an encrypted UserInfo JWT")
  }
  assert_eq(jwt.split(".").collect().length(), 5)
  let plain = @jwe.decrypt(
    jwt,
    key=@jwe.Identity::Rsa(record.private_key()),
    alg=@jwe.Alg::of("RSA-OAEP-256"),
    enc=@jwe.A256Gcm,
  ) catch {
    _ => fail("the UserInfo JWE does not open with the client key")
  }
  guard @json.parse(@utf8.decode(plain))
    is { "sub": String("demo-user"), "aud": String("demo-web"), .. } else {
    fail("expected the signed UserInfo claims inside the JWE")
  }
}

///|
test "UserInfo JWT configuration is validated, registered and echoed" {
  for alg in ["HS256", "none", "bogus"] {
    let client = { ..demo_client(), userinfo_signed_response_alg: Some(alg), }
    assert_true(
      Provider::new(
        "https://id.example.com",
        [client],
        features=Features::all_enabled(),
        formats=Formats::new(access_token=Some("jwt")).unwrap(),
      )
      is Err(InvalidClient("demo-web")),
    )
  }
  let record = generate_key("userinfo-enc-validate", 1000L)
  let jwk : Jwk = { kid: record.kid, n: record.n, e: record.e, }
  // OIDC Core 5.3.2: an encrypted response is a nested signed JWT, so the
  // signing algorithm is mandatory alongside encryption.
  let no_signed = {
    ..demo_client(),
    jwks: [jwk],
    userinfo_encrypted_response_alg: Some("RSA-OAEP-256"),
    userinfo_encrypted_response_enc: Some("A256GCM"),
  }
  assert_true(
    Provider::new(
      "https://id.example.com",
      [no_signed],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  let no_key = {
    ..demo_client(),
    userinfo_signed_response_alg: Some("RS256"),
    userinfo_encrypted_response_alg: Some("RSA-OAEP-256"),
  }
  assert_true(
    Provider::new(
      "https://id.example.com",
      [no_key],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile",
    "jwks": [{ "kty": "RSA", "kid": record.kid, "n": record.n, "e": record.e }],
    "userinfo_signed_response_alg": "RS256",
    "userinfo_encrypted_response_alg": "RSA-OAEP-256",
    "userinfo_encrypted_response_enc": "A256GCM",
  }
  let registration = parse_client_registration(json, "userinfo-rs", None, None).unwrap()
  assert_eq(registration.client.userinfo_signed_response_alg, Some("RS256"))
  assert_eq(
    registration.client.userinfo_encrypted_response_alg,
    Some("RSA-OAEP-256"),
  )
  assert_true(
    registration.metadata
    is {
      "userinfo_signed_response_alg": String("RS256"),
      "userinfo_encrypted_response_alg": String("RSA-OAEP-256"),
      "userinfo_encrypted_response_enc": String("A256GCM"),
      ..
    },
  )
  let provider = Provider::new(
    "https://id.example.com",
    [],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  provider
  .register_dynamic_client(registration, registration_token_hash("token"))
  .unwrap()
  let stored = provider.client("userinfo-rs").unwrap()
  assert_eq(stored.userinfo_signed_response_alg, Some("RS256"))
  assert_eq(stored.userinfo_encrypted_response_alg, Some("RSA-OAEP-256"))
}

///|
test "introspection encryption metadata is validated and registered" {
  let record = generate_key("introspection-enc-reg", 1000L)
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "jwks": [{ "kty": "RSA", "kid": record.kid, "n": record.n, "e": record.e }],
    "introspection_encrypted_response_alg": "RSA-OAEP-256",
    "introspection_encrypted_response_enc": "A128CBC-HS256",
  }
  let registration = parse_client_registration(
    json,
    "introspection-enc",
    None,
    None,
  ).unwrap()
  assert_eq(
    registration.client.introspection_encrypted_response_alg,
    Some("RSA-OAEP-256"),
  )
  assert_eq(
    registration.client.introspection_encrypted_response_enc,
    Some("A128CBC-HS256"),
  )
  // RSA1_5 is refused along with other unsupported shapes.
  let bad : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "jwks": [{ "kty": "RSA", "kid": record.kid, "n": record.n, "e": record.e }],
    "introspection_encrypted_response_alg": "RSA1_5",
  }
  assert_true(
    parse_client_registration(bad, "bad-enc", None, None)
    is Err("unsupported introspection encrypted response configuration"),
  )
}

///|
test "jwtUserinfo and jwtIntrospection feature switches depend on their parents" {
  assert_true(
    Features::new(
      base=Features::all_enabled(),
      userinfo=Some(false),
      jwt_userinfo=Some(true),
    )
    is Err("jwtUserinfo is only available in conjunction with userinfo"),
  )
  assert_true(
    Features::new(
      base=Features::all_enabled(),
      introspection=Some(false),
      jwt_introspection=Some(true),
    )
    is Err(
      "jwtIntrospection is only available in conjunction with introspection",
    ),
  )
  // Turning the parent off also turns an unspecified dependent switch off, so
  // disabling userinfo alone remains a valid configuration.
  let features = Features::new(
    base=Features::all_enabled(),
    userinfo=Some(false),
  ).unwrap()
  assert_false(features.userinfo())
  assert_false(features.jwt_userinfo())
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features~,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard provider.metadata() is Object(fields) else { fail("expected metadata") }
  assert_false(fields.contains("userinfo_signing_alg_values_supported"))
  // With the feature off, a client carrying the metadata still gets plain JSON.
  let client = { ..demo_client(), userinfo_signed_response_alg: Some("RS256"), }
  let provider_off = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::new(
      base=Features::all_enabled(),
      jwt_userinfo=Some(false),
    ).unwrap(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = s46_engine(provider_off)
  let access = s46_access_token(engine)
  assert_true(engine.userinfo_response(access).unwrap() is Plain(_))
}

///|
test "a single registered redirect_uri may be omitted at authorization and token endpoints" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let inferred = provider
    .validate_authorization({ ..valid_request(), redirect_uri: "", })
    .unwrap()
  assert_eq(inferred.redirect_uri, "http://127.0.0.1:8080/callback")
  let strict = Provider::new(
    "https://id.example.com",
    [demo_client()],
    allow_omitting_single_registered_redirect_uri=false,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(
    strict.validate_authorization({ ..valid_request(), redirect_uri: "", })
    is Err({ error: "invalid_request", .. }),
  )
  let multi_client = {
    ..demo_client(),
    redirect_uris: [
      "http://127.0.0.1:8080/callback", "http://127.0.0.1:8081/callback",
    ],
  }
  let multi = Provider::new(
    "https://id.example.com",
    [multi_client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(
    multi.validate_authorization({ ..valid_request(), redirect_uri: "", })
    is Err({ error: "invalid_request", .. }),
  )
  // At the token endpoint the redirect_uri may be omitted after S256 PKCE.
  let engine = s46_engine(provider)
  let code = issue_refreshable_code(engine)
  let tokens = engine.exchange(code, "demo-web", "", verifier).unwrap()
  assert_true(tokens is { "access_token": String(_), .. })
}

///|
test "query access tokens and ID Token claim conformance are configurable" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "allow_omitting_single_registered_redirect_uri": false,
    #| "accept_query_param_access_tokens": true,
    #| "conform_id_token_claims": false,
    #| "clients": [],
    #| "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_false(provider.allow_omitting_single_registered_redirect_uri())
  assert_true(provider.accept_query_param_access_tokens())
  assert_false(provider.conform_id_token_claims())
  let defaults = load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [], \"users\": []}",
      None,
    )
    .unwrap()
    .provider()
  assert_true(defaults.allow_omitting_single_registered_redirect_uri())
  assert_false(defaults.accept_query_param_access_tokens())
  assert_true(defaults.conform_id_token_claims())
}

///|
test "conformIdTokenClaims keeps scope claims in UserInfo unless the ID Token needs them" {
  // Default true: a code-flow ID Token leaves profile claims to UserInfo.
  let default_engine = s46_engine(provider())
  let default_tokens = s46_exchange_tokens(default_engine)
  let default_id = match default_tokens.get("id_token") {
    Some(String(raw)) =>
      match @json.parse(raw) {
        Json::Object(fields) => fields
        _ => fail("expected ID Token claims")
      }
    _ => fail("expected an ID Token")
  }
  assert_false(default_id.contains("name"))
  // conformIdTokenClaims=false: the scope-requested claim comes in the ID Token.
  let nonconform_provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    conform_id_token_claims=false,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let nonconform_engine = s46_engine(nonconform_provider)
  let nonconform_tokens = s46_exchange_tokens(nonconform_engine)
  let nonconform_id = match nonconform_tokens.get("id_token") {
    Some(String(raw)) =>
      match @json.parse(raw) {
        Json::Object(fields) => fields
        _ => fail("expected ID Token claims")
      }
    _ => fail("expected an ID Token")
  }
  assert_true(nonconform_id.get("name") is Some(String("Alice (test)")))
  // A front-channel response_type=id_token carries the scope claims even when
  // conformIdTokenClaims is true.
  let id_request : AuthorizationRequest = {
    ..valid_request(),
    response_type: "id_token",
    response_mode: Some("fragment"),
    code_challenge: "",
    code_challenge_method: "",
  }
  let id_interaction = default_engine.begin(id_request, "browser").unwrap()
  let id_response = default_engine
    .login(id_interaction, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let front_channel = match id_response.parameter("id_token") {
    Some(raw) =>
      match @json.parse(raw) {
        Json::Object(fields) => fields
        _ => fail("expected ID Token claims")
      }
    None => fail("expected an id_token parameter")
  }
  assert_true(front_channel.get("name") is Some(String("Alice (test)")))
  // A refresh ID Token follows the same rule (scope claims included only when
  // the deployment asks for them).
  let refresh = match nonconform_tokens.get("refresh_token") {
    Some(String(refresh)) => refresh
    _ => fail("expected a refresh token")
  }
  let refreshed = nonconform_engine.refresh(refresh, "demo-web").unwrap()
  guard refreshed is { "id_token": String(raw), .. } else {
    fail("expected a refreshed ID Token")
  }
  guard @json.parse(raw) is Json::Object(fields) else {
    fail("expected refreshed ID Token claims")
  }
  assert_true(fields.get("name") is Some(String("Alice (test)")))
}

///|
test "discovery and acrValues extend metadata without overriding derived members" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "acr_values": ["urn:mace:incommon:iap:silver", "urn:mace:incommon:iap:bronze"],
    #| "discovery": {
    #|   "claim_types_supported": ["normal"],
    #|   "opaque_custom": "yes",
    #|   "issuer": "https://evil.example"
    #| },
    #| "clients": [],
    #| "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_eq(provider.acr_values(), [
    "urn:mace:incommon:iap:silver", "urn:mace:incommon:iap:bronze",
  ])
  guard provider.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["acr_values_supported"], [
    "urn:mace:incommon:iap:silver", "urn:mace:incommon:iap:bronze",
  ])
  assert_eq(fields["opaque_custom"], "yes")
  assert_eq(fields["claim_types_supported"], ["normal"])
  // Derived standard members cannot be overridden.
  assert_eq(fields["issuer"], "https://id.example.com")
  // Empty acrValues is omitted from discovery, as upstream does.
  let plain = load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [], \"users\": []}",
      None,
    )
    .unwrap()
    .provider()
  guard plain.metadata() is Object(plain_fields) else {
    fail("expected metadata")
  }
  assert_false(plain_fields.contains("acr_values_supported"))
  assert_true(
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"discovery\": [], \"clients\": [], \"users\": []}",
      None,
    )
    is Err(InvalidConfig("discovery must be an object")),
  )
}

///|
test "web_message response mode renders the plain and JARM shapes" {
  let engine = hybrid_engine(Ref(1000L))
  // Auth response mode: no redirect; the response carries iss because there is
  // no ID Token (OIDC Core / upstream respond.js). `expires_in` stays a string
  // in the engine's parameter list and becomes a number in the rendered page.
  let hybrid_request : AuthorizationRequest = {
    ..valid_request(),
    response_type: "code token",
    response_mode: Some("web_message"),
  }
  let interaction = engine.begin(hybrid_request, "browser").unwrap()
  let response = engine
    .login(interaction, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(response.mode, response_mode_web_message)
  assert_eq(response.status, 200)
  assert_true(response.parameter("access_token") is Some(_))
  assert_eq(response.parameter("iss"), Some("https://id.example.com"))
  // A hybrid response carrying an ID Token does not add iss to the parameters.
  let id_request : AuthorizationRequest = {
    ..valid_request(),
    response_type: "code id_token",
    response_mode: Some("web_message"),
  }
  let id_interaction = engine.begin(id_request, "browser").unwrap()
  let id_response = engine
    .login(id_interaction, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(id_response.mode, response_mode_web_message)
  assert_true(id_response.parameter("id_token") is Some(_))
  assert_eq(id_response.parameter("iss"), None)
  // web_message.jwt seals the response into a signed JWT carried to the page.
  let jwt_request : AuthorizationRequest = {
    ..valid_request(),
    response_mode: Some("web_message.jwt"),
  }
  let jwt_interaction = engine.begin(jwt_request, "browser").unwrap()
  let jwt_response = engine
    .login(jwt_interaction, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(jwt_response.mode, response_mode_web_message)
  guard jwt_response.parameters is [("response", signed)] else {
    fail("expected a single signed response parameter")
  }
  guard @json.parse(signed)
    is {
      "iss": String("https://id.example.com"),
      "aud": String("demo-web"),
      "code": String(_),
      "state": String("caller-state"),
      ..
    } else {
    fail("expected the sealed response payload")
  }
  // Errors in web_message are rendered with status 400 and carry iss + state.
  let error = match
    engine
    .begin_session(
      {
        ..valid_request(),
        response_mode: Some("web_message"),
        prompt: Some("none"),
      },
      "browser",
      None,
    )
    .unwrap() {
    Denied(error_response) => error_response
    _ => fail("expected a denied authorization response")
  }
  assert_eq(error.mode, response_mode_web_message)
  assert_eq(error.status, 400)
  assert_eq(error.parameter("error"), Some("login_required"))
  assert_eq(error.parameter("state"), Some("caller-state"))
  assert_eq(error.parameter("iss"), Some("https://id.example.com"))
}

///|
test "webMessageResponseMode feature switch gates the response mode and discovery" {
  let disabled = Features::new(
    base=Features::all_enabled(),
    web_message_response_mode=Some(false),
  ).unwrap()
  assert_false(disabled.web_message_response_mode())
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=disabled,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard provider.metadata() is Object(fields) else { fail("expected metadata") }
  guard fields["response_modes_supported"] is Array(modes) else {
    fail("expected response_modes_supported")
  }
  assert_false(modes.contains(Json::string("web_message")))
  assert_false(modes.contains(Json::string("web_message.jwt")))
  assert_true(modes.contains(Json::string("query.jwt")))
  assert_true(
    provider.validate_authorization({
      ..valid_request(),
      response_mode: Some("web_message"),
    })
    is Err({ error: "unsupported_response_mode", .. }),
  )
  assert_true(
    provider.validate_authorization({
      ..valid_request(),
      response_mode: Some("web_message.jwt"),
    })
    is Err({ error: "unsupported_response_mode", .. }),
  )
}

///|
test "interaction details describe login/consent prompts and abort denies" {
  let engine = test_engine(Ref(1000L))
  let id = engine.begin(valid_request(), "browser-1").unwrap()
  let details = engine.interaction_details(id, "browser-1").unwrap()
  assert_eq(details.id, id)
  assert_eq(details.prompt, "login")
  assert_eq(details.client_id, "demo-web")
  assert_eq(details.scopes, ["openid", "profile"])
  assert_eq(details.state, Some("caller-state"))
  assert_eq(details.redirect_uri, valid_request().redirect_uri)
  // Another browser cannot inspect the interaction.
  assert_true(
    engine.interaction_details(id, "browser-2")
    is Err({ error: "invalid_request", .. }),
  )
  // Aborting answers the client with access_denied and consumes the interaction.
  let response = engine.abort_interaction(id, "browser-1").unwrap()
  assert_eq(response.parameter("error"), Some("access_denied"))
  assert_eq(response.parameter("iss"), Some("https://id.example.com"))
  assert_true(
    engine.interaction_details(id, "browser-1")
    is Err({ error: "invalid_request", .. }),
  )
  // A stored browser session with no remembered consent needs only consent.
  let session = engine.open_session("demo-user")
  let consent_id = match
    engine
    .begin_session(valid_request(), "browser-2", Some(session.sid))
    .unwrap() {
    NeedsConsent(id) => id
    _ => fail("expected a consent interaction")
  }
  let consent = engine.interaction_details(consent_id, "browser-2").unwrap()
  assert_eq(consent.prompt, "consent")
}

///|
test "url_for and path_for cover upstream route names" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(provider.url_for("token"), Some("https://id.example.com/token"))
  assert_eq(provider.path_for("userinfo"), Some("/me"))
  assert_eq(
    provider.path_for("end_session_confirm"),
    Some("/session/end/confirm"),
  )
  assert_eq(
    provider.path_for("end_session_success"),
    Some("/session/end/success"),
  )
  assert_eq(
    provider.path_for("interaction", uid=Some("abc")),
    Some("/interaction/abc"),
  )
  assert_eq(
    provider.url_for("abort", uid=Some("abc")),
    Some("https://id.example.com/interaction/abc/abort"),
  )
  assert_eq(provider.path_for("interaction"), None)
  assert_eq(provider.path_for("abort"), None)
  assert_eq(provider.path_for("nope"), None)
  let routes = Routes::new(token=Some("/oauth/token")).unwrap()
  let remapped = Provider::new(
    "https://id.example.com",
    [demo_client()],
    routes~,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(
    remapped.url_for("token"),
    Some("https://id.example.com/oauth/token"),
  )
}

///|
test "protocol events cover interaction, session and token lifecycle" {
  let counter = EventCounter::new()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s46-event-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    observe=Some(event => counter.record(event)),
  )
  let session = engine.open_session("demo-user")
  assert_true(counter.count("session.saved") == 1L)
  let id = engine.begin(refresh_request(), "browser").unwrap()
  assert_true(counter.count("interaction.started") == 1L)
  let response = engine
    .login(
      id,
      "browser",
      Some("demo-user"),
      consent=true,
      session_id=Some(session.sid),
    )
    .unwrap()
  let code = response.parameter("code").unwrap()
  assert_true(counter.count("interaction.ended") == 1L)
  assert_true(counter.count("authorization_code.saved") == 1L)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "refresh_token": String(refresh), .. } else {
    fail("expected a refresh token")
  }
  assert_true(counter.count("authorization_code.consumed") == 1L)
  assert_true(counter.count("access_token.issued") >= 1L)
  assert_true(counter.count("refresh_token.saved") == 1L)
  assert_true(counter.count("token.issued") == 1L)
  ignore(engine.refresh(refresh, "demo-web").unwrap())
  assert_true(counter.count("refresh_token.consumed") == 1L)
  assert_true(counter.count("refresh_token.saved") == 2L)
  // Revocation destroys the family and reports the grant-level event.
  engine.revoke(refresh, "demo-web")
  assert_true(counter.count("refresh_token.destroyed") >= 1L)
  assert_true(counter.count("grant.revoked") >= 1L)
  // Aborting an interaction ends it as well.
  let aborted = engine.begin(valid_request(), "browser-2").unwrap()
  ignore(engine.abort_interaction(aborted, "browser-2").unwrap())
  assert_true(counter.count("interaction.ended") == 2L)
  engine.close_session(session.sid)
  assert_true(counter.count("session.destroyed") == 1L)
}
