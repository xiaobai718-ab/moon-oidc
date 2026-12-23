///|
/// S21: session-bound tokens. With `session_bound_tokens` on, a token that
/// carries a `sid` dies when that browser session ends, even though the signed
/// access token's own expiry has not passed.

///|
fn session_bound_engine(now : Ref[Int64], bound : Bool) -> AuthorizationServer {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    session_bound_tokens=bound,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s21-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// A consenting login through a fresh browser session: the session id and the
/// tokens the code earned.
fn session_bound_flow(engine : AuthorizationServer) -> (String, Json) {
  let session = engine.open_session("demo-user")
  let id = engine.begin(refresh_request(), "browser").unwrap()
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
  let tokens = engine
    .exchange(code, "demo-web", refresh_request().redirect_uri, verifier)
    .unwrap()
  (session.sid, tokens)
}

///|
test "a session-bound token stops working when the session ends" {
  let engine = session_bound_engine(Ref(1000L), true)
  let (sid, tokens) = session_bound_flow(engine)
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected access and refresh tokens")
  }
  // While the session lives, the token works and introspection says so.
  assert_true(engine.userinfo(access) is Ok({ "sub": String("demo-user"), .. }))
  assert_true(engine.introspect(access, "demo-web") is { "active": True, .. })
  engine.close_session(sid)
  // The same token is dead, and the refresh token cannot resurrect the family.
  assert_true(engine.userinfo(access) is Err({ error: "invalid_token", .. }))
  assert_true(engine.introspect(access, "demo-web") is { "active": False, .. })
  assert_true(
    engine.refresh(refresh, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "without session binding a token outlives the browser session" {
  let engine = session_bound_engine(Ref(1000L), false)
  let (sid, tokens) = session_bound_flow(engine)
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected access and refresh tokens")
  }
  engine.close_session(sid)
  // The default deployment keeps the old semantics: logout ends the browser
  // session, not the tokens already issued.
  assert_true(engine.userinfo(access) is Ok({ "sub": String("demo-user"), .. }))
  assert_true(engine.refresh(refresh, "demo-web") is Ok(_))
}
