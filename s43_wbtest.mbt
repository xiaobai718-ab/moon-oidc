///|
/// S46: JWT-ized introspection (upstream's `features.jwtIntrospection`). A client that
/// registered `introspection_signed_response_alg` gets the RFC 7662 object as a signed JWT,
/// so a resource server can tell the answer came from this issuer; everyone else keeps the
/// plain object.

///|
/// A provider with one client that asked for signed introspection and one that did not.
fn introspection_provider(alg : String?) -> Provider {
  // `demo-web` is the client these tests authenticate as, so making it the one that asked
  // for signed answers lets the signed path introspect a token it actually owns.
  let owner = { ..demo_client(), introspection_signed_response_alg: alg, }
  let other = {
    ..demo_client(),
    client_id: "plain-client",
    introspection_signed_response_alg: None,
  }
  Provider::new(
    "https://id.example.com",
    [owner, other],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
}

///|
/// An engine whose signer produces a readable claim set instead of a JWT, so a test can
/// check what was signed.
fn introspection_engine(alg : String?) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    introspection_provider(alg),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s43-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
test "a client that asked for signed introspection gets a JWT" {
  let engine = introspection_engine(Some("RS256"))
  let session = engine.open_session("demo-user")
  let first = match
    engine.begin_session(valid_request(), "browser", Some(session.sid)) {
    Ok(NeedsConsent(id)) => id
    _ => fail("expected a consent interaction")
  }
  ignore(engine.approve(first, "browser", consent=true).unwrap())
  let response = match
    engine.begin_session(valid_request(), "browser", Some(session.sid)) {
    Ok(CodeIssued(response)) => response
    _ => fail("expected a code")
  }
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  let access = match tokens {
    { "access_token": String(access), .. } => access
    _ => fail("expected an access token")
  }
  // The client that asked for it gets the answer as a claim set the deployment signed.
  let signed = match engine.introspect_for(access, "demo-web") {
    Signed(signed) => signed
    Plain(_) => fail("expected a signed introspection answer")
  }
  // RFC 9701: the signed answer carries the introspection object in
  // `token_introspection`, with `iss`/`aud`/`iat` beside it. This engine
  // serializes claims instead of producing a compact JWT; a real host signs the
  // same payload with `typ=token-introspection+jwt`.
  guard @json.parse(signed)
    is {
      "token_introspection": { "active": True, "client_id": String(client), .. },
      "iss": String(issuer),
      "aud": String(aud),
      "iat": Number(iat, ..),
      ..
    } else {
    fail("expected an active introspection answer")
  }
  assert_eq(client, "demo-web")
  assert_eq(issuer, "https://id.example.com")
  assert_eq(aud, "demo-web")
  assert_eq(iat.to_int64(), 1000L)
  // A client that asked for nothing keeps the plain object.
  assert_true(engine.introspect_for(access, "plain-client") is Plain(_))
}

///|
test "an algorithm this build cannot sign is refused, not quietly ignored" {
  // Only the algorithms in `introspection_signing_alg_values()` may be named. Anything else
  // is refused when the client is configured, so the answer shape never silently falls back
  // to plain JSON for a client that asked for a signature.
  for alg in ["HS256", "none", "bogus"] {
    let client = {
      ..demo_client(),
      introspection_signed_response_alg: Some(alg),
    }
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
}

///|
test "the signed answer is advertised and a registered client may choose it" {
  let metadata = introspection_provider(None).metadata()
  guard metadata is Object(fields) else { fail("expected metadata object") }
  // OIDC Discovery 3: the algorithms a client may name here.
  assert_eq(fields["introspection_signing_alg_values_supported"], [
    "RS256", "PS256", "ES256", "Ed25519", "EdDSA",
  ])
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile",
    "introspection_signed_response_alg": "RS256",
  }
  let registration = parse_client_registration(json, "signed-rs", None, None).unwrap()
  assert_eq(
    registration.client.introspection_signed_response_alg,
    Some("RS256"),
  )
  // RFC 7591 3.2.1: the registration response echoes what the client asked for, so reading
  // the registration tells the client what its introspection answers will look like.
  assert_true(
    registration.metadata
    is { "introspection_signed_response_alg": String("RS256"), .. },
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
  assert_eq(
    provider.client("signed-rs").unwrap().introspection_signed_response_alg,
    Some("RS256"),
  )
  let unsupported : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "introspection_signed_response_alg": "HS256",
  }
  assert_true(
    parse_client_registration(unsupported, "signed-hs", None, None)
    is Err("unsupported introspection_signed_response_alg"),
  )
}

///|
/// Issue one live access token through the normal code flow.
fn signed_introspection_token(engine : AuthorizationServer) -> String raise {
  let session = engine.open_session("demo-user")
  let first = match
    engine.begin_session(valid_request(), "browser", Some(session.sid)) {
    Ok(NeedsConsent(id)) => id
    _ => fail("expected a consent interaction")
  }
  ignore(engine.approve(first, "browser", consent=true).unwrap())
  let response = match
    engine.begin_session(valid_request(), "browser", Some(session.sid)) {
    Ok(CodeIssued(response)) => response
    _ => fail("expected a code")
  }
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  match tokens {
    { "access_token": String(access), .. } => access
    _ => fail("expected an access token")
  }
}

///|
test "introspection is JSON unless the request negotiates the JWT media type" {
  let engine = introspection_engine(Some("RS256"))
  let access = signed_introspection_token(engine)
  // Without the Accept negotiation the same client keeps receiving the plain
  // RFC 7662 object, as upstream's `ctx.accepts('json', JWT)` decides.
  match engine.introspect_response(access, "demo-web", accept_jwt=false) {
    Ok(Plain(answer)) =>
      assert_true(
        answer is { "active": True, "client_id": String("demo-web"), .. },
      )
    _ => fail("expected a plain introspection answer")
  }
  match engine.introspect_response(access, "demo-web", accept_jwt=true) {
    Ok(Signed(signed)) =>
      assert_true(
        @json.parse(signed)
        is { "token_introspection": { "active": True, .. }, .. },
      )
    _ => fail("expected a signed introspection answer")
  }
}

///|
test "a client requiring encrypted introspection is refused without the JWT Accept" {
  let record = generate_key("introspection-enc-1", 1000L)
  let jwk : Jwk = { kid: record.kid, n: record.n, e: record.e, }
  let owner = {
    ..demo_client(),
    jwks: [jwk],
    introspection_signed_response_alg: Some("RS256"),
    introspection_encrypted_response_alg: Some("RSA-OAEP-256"),
    introspection_encrypted_response_enc: Some("A256GCM"),
    authorization_signed_response_alg: None,
    authorization_encrypted_response_alg: None,
    authorization_encrypted_response_enc: None,
    request_object_signing_alg: None,
    default_acr_values: [],
    require_auth_time: false,
    extra_metadata: Map([]),
    jose: ClientJose::default(),
    tls_subject_selector: None,
    ciba: CibaClient::default(),
  }
  let provider = Provider::new(
    "https://id.example.com",
    [owner],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s43-enc-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let access = signed_introspection_token(engine)
  // A client that asked for encryption cannot fall back to plain JSON.
  assert_true(
    engine.introspect_response(access, "demo-web", accept_jwt=false)
    is Err({ error: "invalid_request", .. }),
  )
  let jwt = match
    engine.introspect_response(access, "demo-web", accept_jwt=true) {
    Ok(Signed(jwt)) => jwt
    _ => fail("expected an encrypted introspection answer")
  }
  // Five compact JWE segments; opening it yields the signed JSON payload.
  assert_eq(jwt.split(".").collect().length(), 5)
  let plain = @jwe.decrypt(
    jwt,
    key=@jwe.Identity::Rsa(record.private_key()),
    alg=@jwe.Alg::of("RSA-OAEP-256"),
    enc=@jwe.A256Gcm,
  ) catch {
    _ => fail("the introspection JWE does not open with the client key")
  }
  let payload = @json.parse(@utf8.decode(plain)) catch {
    _ => fail("the decrypted introspection payload is not JSON")
  }
  assert_true(
    payload
    is {
      "token_introspection": {
        "active": True,
        "client_id": String("demo-web"),
        ..
      },
      ..
    },
  )
}
