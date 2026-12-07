///|
/// A consumed code must not come back after a restart: the snapshot taken after
/// consumption is what a restarted process would load.
test "consumed code does not survive a restart" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let code = issue_code(engine)
  let consumed = engine.consume(code)
  assert_true(consumed is Some(_))
  // The host persists here; the in-memory ticket is lost with the process.
  let snapshot = engine.snapshot()
  let restarted = test_engine(now)
  match restarted.restore(snapshot) {
    Ok(_) => ()
    Err(error) => fail("restore failed: " + error)
  }
  assert_true(
    restarted.exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "live access tokens and replay tombstones survive a restart" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  let restarted = test_engine(now)
  match restarted.restore(engine.snapshot()) {
    Ok(_) => ()
    Err(error) => fail("restore failed: " + error)
  }
  // The token still works after a restart...
  assert_true(restarted.userinfo(access) is Ok(_))
  // ...and a replayed code still revokes it, so the tombstone persisted.
  assert_true(
    restarted.exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    is Err(_),
  )
  assert_true(restarted.userinfo(access) is Err({ error: "invalid_token", .. }))
}

///|
test "a corrupt state document is rejected instead of silently reset" {
  let engine = test_engine(Ref(1000L))
  assert_true(engine.restore(Json::null()) is Err(_))
  assert_true(engine.restore({ "version": Json::number(1) }) is Err(_))
  assert_true(
    engine.restore({
      "version": Json::number(4),
      "codes": Json::array([]),
      "access": Json::array([]),
      "used": Json::array([]),
    })
    is Err(_),
  )
  // A version 2 shell with no grants is valid and applies nothing.
  assert_true(
    engine.restore({
      "version": Json::number(2),
      "codes": Json::array([]),
      "access": Json::array([]),
      "used": Json::array([]),
      "refresh": Json::array([]),
      "access_family": Json::array([]),
    })
    is Ok(_),
  )
  let malformed : Json = {
    "version": Json::number(1),
    "codes": Json::array([
      { "code": Json::string("c"), "subject": Json::string("u") },
    ]),
    "access": Json::array([]),
    "used": Json::array([]),
  }
  assert_true(engine.restore(malformed) is Err(_))
  // Nothing was partially applied: every collection is still empty.
  assert_true(
    engine.snapshot()
    is {
      "codes": Array(codes),
      "access": Array(access),
      "used": Array(used),
      ..
    } &&
    codes.is_empty() &&
    access.is_empty() &&
    used.is_empty(),
  )
}

///|
test "snapshot keeps per-client and per-user bindings" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let code = issue_code(engine)
  let restarted = test_engine(now)
  match restarted.restore(engine.snapshot()) {
    Ok(_) => ()
    Err(error) => fail("restore failed: " + error)
  }
  // The restored code still checks its client and redirect bindings.
  assert_true(
    restarted.exchange(code, "other", valid_request().redirect_uri, verifier)
    is Err(_),
  )
  assert_true(
    restarted.exchange(
      code, "demo-web", "https://evil.example/callback", verifier,
    )
    is Err(_),
  )
}
