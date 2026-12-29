///|
/// S8: the negative cases the conformance plans lean on most, asserted at the
/// engine boundary so a protocol mistake fails here rather than in a browser.

///|
test "userinfo requires a token issued with the openid scope" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let request = provider().validate_authorization(valid_request()).unwrap()
  // A resource token that never asked for identity claims must not reach the
  // UserInfo endpoint (OIDC Core 5.3.1).
  let profile_only = engine
    .issue_access_token(
      { ..request, scopes: ["profile"], },
      "demo-user",
      1000L,
      None,
      None,
    )
    .unwrap()
  assert_true(
    engine.userinfo(profile_only) is Err({ error: "insufficient_scope", .. }),
  )
  let identity = engine
    .issue_access_token(request, "demo-user", 1000L, None, None)
    .unwrap()
  assert_true(engine.userinfo(identity) is Ok(_))
}

///|
test "an authorization code cannot be redeemed by another client" {
  let engine = mixed_engine(Ref(1000L))
  let code = issue_code(engine) // issued to demo-web
  assert_true(
    engine.exchange(
      code,
      "confidential-app",
      "http://127.0.0.1:8082/callback",
      verifier,
      client_secret=Some("client-secret"),
    )
    is Err({ error: "invalid_grant", .. }),
  )
  // The misdirected attempt burned the code instead of leaving it usable.
  assert_true(
    engine.exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "the ID Token carries the claim set OIDC Core 3.1.3.6 requires" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let engine = s2_engine(now, captured)
  // Upstream assignClaims only puts auth_time in the ID Token when the request
  // asks for it; this scenario asks through prompt=login.
  let code = issue_code_for(engine, {
    ..valid_request(),
    prompt: Some("login"),
  })
  engine
  .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
  .unwrap()
  |> ignore
  guard captured.val is Object(fields) else { fail("expected ID Token claims") }
  // `auth_time` distinguishes the ID Token from the access token signed before
  // it with the same capturing signer.
  assert_true(fields.contains("auth_time"))
  assert_eq(fields.get("iss"), Some(Json::string("https://id.example.com")))
  assert_eq(fields.get("aud"), Some(Json::string("demo-web")))
  assert_eq(fields.get("sub"), Some(Json::string("demo-user")))
  assert_eq(fields.get("nonce"), Some(Json::string("caller-nonce")))
  guard fields.get("iat") is Some(Number(iat, ..)) else { fail("no iat") }
  guard fields.get("exp") is Some(Number(exp, ..)) else { fail("no exp") }
  assert_eq(iat.to_int(), 1000)
  // The ID Token lives for the configured ID Token TTL (upstream default 3600).
  let id_token_exp = (1000L + Ttl::default().id_token()).to_int()
  assert_eq(exp.to_int(), id_token_exp)
  // A single audience needs no authorized party, and the plain code flow
  // carries no front-channel hash.
  assert_false(fields.contains("azp"))
  assert_false(fields.contains("c_hash"))
  assert_false(fields.contains("at_hash"))
}
