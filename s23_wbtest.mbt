///|
/// S23: token exchange (RFC 8693). A client trades an access token it holds for a
/// narrower one; the subject, the session and the sender constraints carry over,
/// and the new token can only shrink what the old one granted.

///|
fn exchange_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client(), confidential_client()],
    resources=["https://api.example.com"],
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s23-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// A freshly issued access token with the full `openid profile` scope.
fn exchange_subject(engine : AuthorizationServer) -> String raise {
  let id = engine.begin(valid_request(), "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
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
fn exchange(
  engine : AuthorizationServer,
  subject_token : String,
  scope~ : String? = None,
  audience~ : String? = None,
) -> Result[Json, OAuthError] {
  engine.token_exchange(
    "demo-web",
    subject_token,
    token_type_access,
    scope~,
    audience~,
  )
}

///|
test "an exchange narrows the scope and keeps the subject" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  let result = exchange(engine, subject, scope=Some("openid")).unwrap()
  guard result
    is {
      "access_token": String(exchanged),
      "issued_token_type": String(issued),
      "token_type": String(token_type),
      "scope": String(scope),
      ..
    } else {
    fail("expected an exchanged access token")
  }
  assert_eq(issued, token_type_access)
  assert_eq(token_type, "Bearer")
  assert_eq(scope, "openid")
  // The new token describes the same user with the narrower scope.
  assert_true(
    engine.introspect(exchanged, "demo-web")
    is {
      "active": True,
      "sub": String("demo-user"),
      "scope": String("openid"),
      ..
    },
  )
  assert_true(
    engine.userinfo(exchanged) is Ok({ "sub": String("demo-user"), .. }),
  )
}

///|
test "an exchange cannot widen the scope" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  assert_true(
    exchange(engine, subject, scope=Some("openid email"))
    is Err({ error: "invalid_scope", .. }),
  )
  // An empty scope is a request error rather than "everything".
  assert_true(
    exchange(engine, subject, scope=Some(""))
    is Err({ error: "invalid_scope", .. }),
  )
}

///|
test "an exchange names an audience this deployment serves" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  let result = exchange(
    engine,
    subject,
    scope=Some("openid"),
    audience=Some("https://api.example.com"),
  ).unwrap()
  guard result is { "access_token": String(exchanged), .. } else {
    fail("expected an exchanged access token")
  }
  assert_true(
    engine.introspect(exchanged, "demo-web")
    is { "aud": String("https://api.example.com"), .. },
  )
  // A resource token is not an identity token, so UserInfo refuses it.
  assert_true(engine.userinfo(exchanged) is Err({ error: "invalid_token", .. }))
  // An audience the deployment does not serve is invalid_target.
  assert_true(
    exchange(engine, subject, audience=Some("https://evil.example.com"))
    is Err({ error: "invalid_target", .. }),
  )
}

///|
test "only the token's own client may exchange it" {
  let engine = exchange_engine(Ref(1000L))
  let subject = exchange_subject(engine)
  // A different (confidential) client cannot mint tokens for this user.
  assert_true(
    engine.token_exchange(
      "confidential-app",
      subject,
      token_type_access,
      client_secret=Some("client-secret"),
    )
    is Err({ error: "invalid_grant", .. }),
  )
  // An unknown token is a grant error, not a server error.
  assert_true(
    exchange(engine, "not-a-token") is Err({ error: "invalid_grant", .. }),
  )
  // The only subject token type understood here is an access token.
  assert_true(
    engine.token_exchange(
      "demo-web", subject, "urn:ietf:params:oauth:token-type:jwt",
    )
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "an expired subject token cannot be exchanged" {
  let now = Ref(1000L)
  let engine = exchange_engine(now)
  let subject = exchange_subject(engine)
  now.val += 601L
  assert_true(
    exchange(engine, subject, scope=Some("openid"))
    is Err({ error: "invalid_grant", .. }),
  )
}
