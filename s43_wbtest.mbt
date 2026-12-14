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
  Provider::new("https://id.example.com", [owner, other]).unwrap()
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
  // The shape follows the deployment's signer: this engine serializes claims, a real host
  // produces a compact JWT. What matters is that the signer saw the introspection object for
  // a live token — `active` true, and the client it was issued to.
  guard @json.parse(signed)
    is { "active": True, "client_id": String(client), .. } else {
    fail("expected an active introspection answer")
  }
  assert_eq(client, "demo-web")
  // A client that asked for nothing keeps the plain object.
  assert_true(engine.introspect_for(access, "plain-client") is Plain(_))
}

///|
test "an algorithm this build cannot sign is refused, not quietly ignored" {
  // Only the algorithms in `introspection_signing_alg_values()` may be named. Anything else
  // is refused when the client is configured, so the answer shape never silently falls back
  // to plain JSON for a client that asked for a signature.
  for alg in ["HS256", "none", "PS256"] {
    let client = {
      ..demo_client(),
      introspection_signed_response_alg: Some(alg),
    }
    assert_true(
      Provider::new("https://id.example.com", [client])
      is Err(InvalidClient("demo-web")),
    )
  }
}

///|
test "the signed answer is advertised and a registered client may choose it" {
  let metadata = introspection_provider(None).metadata()
  guard metadata is Object(fields) else { fail("expected metadata object") }
  // OIDC Discovery 3: the algorithms a client may name here.
  assert_eq(fields["introspection_signing_alg_values_supported"], ["RS256"])
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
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
  let provider = Provider::new("https://id.example.com", []).unwrap()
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
    "scope": "openid",
    "introspection_signed_response_alg": "HS256",
  }
  assert_true(
    parse_client_registration(unsupported, "signed-hs", None, None)
    is Err("unsupported introspection_signed_response_alg"),
  )
}
