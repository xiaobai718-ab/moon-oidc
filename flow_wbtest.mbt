///|
let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

///|
/// Test accounts: the flow engine never authenticates passwords itself, but
/// UserInfo claims come from this adapter.
fn test_accounts() -> AccountStore {
  AccountStore::new([
    {
      subject: "demo-user",
      username: "alice",
      password_hash: "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$not-a-real-key",
      name: Some("Alice (test)"),
      email: Some("alice@example.test"),
      email_verified: false,
    },
    {
      subject: "demo-user-2",
      username: "bob",
      password_hash: "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$not-a-real-key",
      name: Some("Bob (test)"),
      email: Some("bob@example.test"),
      email_verified: true,
    },
  ]).unwrap()
}

///|
fn test_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "test-only-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// The same engine over a deployment that also allows the implicit-token
/// response types (`code token`, `code id_token token`).
fn hybrid_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    hybrid_provider(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "test-only-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
fn issue_code(engine : AuthorizationServer) -> String {
  issue_code_for(engine, valid_request())
}

///|
/// Issue a code for a specific request, for scenarios that need a scope or
/// prompt other than `valid_request`'s (for example a refresh-token grant).
fn issue_code_for(
  engine : AuthorizationServer,
  request : AuthorizationRequest,
) -> String {
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  response.parameter("code").unwrap()
}

///|
/// A code whose exchange carries a refresh token: upstream issues one only for an
/// `offline_access` grant that prompted for consent.
fn issue_refreshable_code(engine : AuthorizationServer) -> String {
  issue_code_for(engine, refresh_request())
}

///|
test "PKCE RFC 7636 appendix B vector" {
  assert_eq(
    pkce_challenge(verifier),
    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  )
}

///|
test "interaction expires before login" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let id = engine.begin(valid_request(), "browser").unwrap()
  now.val = 1000L + Ttl::default().interaction() + 1L
  assert_true(
    engine.login(id, "browser", Some("demo-user"), consent=true) is Err(_),
  )
}

///|
test "code expires before token exchange" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let code = issue_code(engine)
  now.val = 1060L
  assert_true(
    engine.exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "incorrect verifier burns authorization code" {
  let engine = test_engine(Ref(1000L))
  let code = issue_code(engine)
  assert_true(
    engine.exchange(code, "demo-web", valid_request().redirect_uri, "wrong")
    is Err(_),
  )
  assert_true(
    engine.exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    is Err(_),
  )
}

///|
test "valid token grants access until expiry" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(token), .. } else {
    fail("expected an access token")
  }
  assert_true(engine.userinfo(token) is Ok(_))
  // The access token lives for the configured access-token TTL (upstream default 3600).
  let access_token_ttl = Ttl::default().access_token()
  now.val = 1000L + access_token_ttl + 1L
  assert_true(engine.userinfo(token) is Err({ error: "invalid_token", .. }))
}

///|
test "authorization code replay revokes its access token" {
  let engine = test_engine(Ref(1000L))
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(token), .. } else {
    fail("expected an access token")
  }
  assert_true(
    engine.exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    is Err(_),
  )
  assert_true(engine.userinfo(token) is Err(_))
}

///|
test "password retries are bounded and browser bound" {
  let engine = test_engine(Ref(1000L))
  let id = engine.begin(valid_request(), "browser").unwrap()
  assert_true(
    engine.login(id, "attacker", Some("demo-user"), consent=true) is Err(_),
  )
  for _ in 0..<5 {
    assert_true(engine.login(id, "browser", None, consent=true) is Err(_))
  }
  assert_true(
    engine.login(id, "browser", Some("demo-user"), consent=true) is Err(_),
  )
}

///|
test "denying consent creates no code" {
  let engine = test_engine(Ref(1000L))
  let id = engine.begin(valid_request(), "browser").unwrap()
  assert_true(
    engine.login(id, "browser", Some("demo-user"), consent=false) is Ok(_),
  )
  assert_true(
    engine.snapshot() is { "codes": Array(codes), .. } && codes.is_empty(),
  )
}

///|
test "userinfo releases only authorized scope claims" {
  let engine = test_engine(Ref(1000L))
  let id = engine
    .begin({ ..valid_request(), scope: "openid", }, "browser")
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  let info = engine.userinfo(access).unwrap()
  assert_true(
    info is Object(fields) &&
    fields.length() == 1 &&
    fields.get("sub") == Some(Json::string("demo-user")),
  )
}

///|
test "ID Token NumericDate values are JSON numbers" {
  let captured = Ref(Json::null())
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "test-only-" + count.val.to_string()
    },
    sign=claims => {
      captured.val = claims
      claims.stringify()
    },
  )
  let request = { ..valid_request(), prompt: Some("login"), }
  let code = issue_code_for(engine, request)
  engine.exchange(code, "demo-web", request.redirect_uri, verifier).unwrap()
  |> ignore
  assert_true(
    captured.val is Object(fields) &&
    fields.get("iat") is Some(Number(1000, ..)) &&
    fields.get("exp") is Some(Number(exp, ..)) &&
    exp == 1000.0 + Ttl::default().access_token().to_double() &&
    fields.get("auth_time") is Some(Number(1000, ..)),
  )
}

///|
test "an access token names its owning client for host policy" {
  let engine = test_engine(Ref(1000L))
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(token), .. } else {
    fail("expected an access token")
  }
  assert_eq(engine.access_token_client_id(token), Some("demo-web"))
  assert_eq(engine.access_token_client_id("not-a-token"), None)
}
