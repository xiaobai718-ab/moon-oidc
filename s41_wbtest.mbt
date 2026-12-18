///|
/// S41: OIDC Session Management 1.0. The authorization response carries a
/// `session_state`; the RP asks this deployment whether the browser session behind it is
/// still the one it remembers, and the value is a hash over client, origin and browser
/// state so neither side has to trust the other's identifiers.

///|
test "a session state is recomputed the same way twice" {
  let state = session_state(
    "demo-web", "http://127.0.0.1:8080", "session-1", "salt-1",
  )
  // `<base64url sha256>.salt`, and the digest covers exactly the four parts.
  let parts = state.split(".").collect()
  assert_eq(parts.length(), 2)
  assert_eq(parts[1].to_owned(), "salt-1")
  assert_eq(
    state,
    session_state("demo-web", "http://127.0.0.1:8080", "session-1", "salt-1"),
  )
  // Any one of the four parts changing changes the value.
  assert_true(
    state !=
    session_state("demo-web", "http://127.0.0.1:8080", "session-2", "salt-1"),
  )
  assert_true(
    state !=
    session_state("demo-web", "https://rp.example", "session-1", "salt-1"),
  )
  assert_true(
    state !=
    session_state(
      "other-client", "http://127.0.0.1:8080", "session-1", "salt-1",
    ),
  )
  assert_true(
    state !=
    session_state("demo-web", "http://127.0.0.1:8080", "session-1", "salt-2"),
  )
}

///|
test "the check answers unchanged, changed or error" {
  let state = session_state(
    "demo-web", "http://127.0.0.1:8080", "session-1", "salt-1",
  )
  let origin = "http://127.0.0.1:8080"
  assert_true(
    check_session_state(state, "demo-web", origin, Some("session-1"))
    is Unchanged,
  )
  // The browser moved to another session, or signed out altogether.
  assert_true(
    check_session_state(state, "demo-web", origin, Some("session-2")) is Changed,
  )
  assert_true(check_session_state(state, "demo-web", origin, None) is Changed)
  // Another client asking about this value must not be told it is valid.
  assert_true(
    check_session_state(state, "other-client", origin, Some("session-1"))
    is Changed,
  )
  // A value that is not `<digest>.<salt>` is an error, not a silent "changed".
  assert_true(
    check_session_state("not-a-state", "demo-web", origin, None) is Error,
  )
  assert_true(check_session_state(".", "demo-web", origin, None) is Error)
}

///|
test "the authorization response carries a checkable session state" {
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s41-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let session = engine.open_session("demo-user")
  // Approve once so the second request issues a code directly.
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
  let state = match response.parameter("session_state") {
    Some(state) => state
    None => fail("expected a session_state in the authorization response")
  }
  // It was computed over this browser's session and this client's origin.
  assert_true(
    check_session_state(
      state,
      "demo-web",
      origin_of(valid_request().redirect_uri),
      Some(session.sid),
    )
    is Unchanged,
  )
  // Ending the session makes the same value answer `changed`.
  engine.close_session(session.sid)
  assert_true(
    check_session_state(
      state,
      "demo-web",
      origin_of(valid_request().redirect_uri),
      None,
    )
    is Changed,
  )
  // Upstream discovery.js never emits `check_session_iframe`, so neither does this
  // build: the session_state value is published in authorization responses only.
  assert_true(
    match provider().metadata() {
      Object(fields) => !fields.contains("check_session_iframe")
      _ => false
    },
  )
}
