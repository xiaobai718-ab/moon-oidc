///|
/// The first request from a signed-in browser asks for consent, then a stored
/// consent lets later requests skip the prompt entirely.
test "a session with stored consent issues codes without a prompt" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let session = engine.open_session("demo-user")
  let first = engine
    .begin_session(valid_request(), "browser", Some(session.sid))
    .unwrap()
  guard first is NeedsConsent(id) else { fail("expected a consent prompt") }
  let approved = engine.approve(id, "browser", consent=true).unwrap()
  assert_eq(approved.redirect_uri, valid_request().redirect_uri)
  assert_true(approved.parameter("code") is Some(_))
  let second = engine
    .begin_session(valid_request(), "browser", Some(session.sid))
    .unwrap()
  guard second is CodeIssued(response) else {
    fail("expected a code without a prompt")
  }
  let code = response.parameter("code").unwrap()
  // The code is a real one: it can be redeemed for this user.
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected tokens")
  }
  let info = engine.userinfo(access).unwrap()
  guard info is { "sub": String(subject), .. } else {
    fail("expected a subject")
  }
  assert_eq(subject, "demo-user")
}

///|
test "expired or closed sessions fall back to a password prompt" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let session = engine.open_session("demo-user")
  assert_true(
    engine.begin_session(valid_request(), "browser", None) is Ok(NeedsLogin(_)),
  )
  // An unknown sid is treated as no session.
  assert_true(
    engine.begin_session(valid_request(), "browser", Some("unknown"))
    is Ok(NeedsLogin(_)),
  )
  now.val = 1000L + session_lifetime + 1L
  assert_true(
    engine.begin_session(valid_request(), "browser", Some(session.sid))
    is Ok(NeedsLogin(_)),
  )
  // A closed session asks for a password again.
  now.val = 1000L
  let fresh = engine.open_session("demo-user")
  engine.close_session(fresh.sid)
  assert_true(
    engine.begin_session(valid_request(), "browser", Some(fresh.sid))
    is Ok(NeedsLogin(_)),
  )
}

///|
test "consent is browser bound and refuses a foreign browser" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let session = engine.open_session("demo-user")
  let outcome = engine
    .begin_session(valid_request(), "browser", Some(session.sid))
    .unwrap()
  guard outcome is NeedsConsent(id) else { fail("expected consent") }
  assert_true(engine.approve(id, "other-browser", consent=true) is Err(_))
  // The interaction was not consumed by the failed attempt.
  assert_true(engine.approve(id, "browser", consent=false) is Ok(_))
  // Denying a consent prompts again next time.
  assert_true(
    engine.begin_session(valid_request(), "browser", Some(session.sid))
    is Ok(NeedsConsent(_)),
  )
}

///|
test "sessions and consents survive a restart" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let session = engine.open_session("demo-user")
  let outcome = engine
    .begin_session(valid_request(), "browser", Some(session.sid))
    .unwrap()
  guard outcome is NeedsConsent(id) else { fail("expected consent") }
  engine.approve(id, "browser", consent=true).unwrap() |> ignore
  let restarted = test_engine(now)
  match restarted.restore(engine.snapshot()) {
    Ok(_) => ()
    Err(error) => fail("restore failed: " + error)
  }
  guard restarted.begin_session(valid_request(), "browser", Some(session.sid))
    is Ok(CodeIssued(_)) else {
    fail("session or consent did not survive the restart")
  }
}
