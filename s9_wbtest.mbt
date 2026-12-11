///|
/// S9: `prompt` and `max_age` decide whether a stored session and a stored
/// consent may stand in for a fresh authentication and a fresh decision
/// (OIDC Core 3.1.2.1), so they are asserted at the engine boundary.

///|
fn prompt_request(prompt : String?, max_age : Int64?) -> AuthorizationRequest {
  { ..valid_request(), prompt, max_age, }
}

///|
/// Store one consent for demo-web so a later request only depends on the
/// parameter under test.
fn grant_consent(engine : AuthorizationServer, session : Session) -> Unit raise {
  let outcome = engine
    .begin_session(valid_request(), "browser", Some(session.sid))
    .unwrap()
  guard outcome is NeedsConsent(id) else { fail("expected a consent prompt") }
  engine.approve(id, "browser", consent=true).unwrap() |> ignore
}

///|
test "prompt=none answers an error response instead of a form" {
  let engine = test_engine(Ref(1000L))
  let outcome = engine
    .begin_session(prompt_request(Some("none"), None), "browser", None)
    .unwrap()
  guard outcome is Denied(response) else { fail("expected an error response") }
  assert_eq(response.parameter("error"), Some("login_required"))
  // The answer still belongs to the client, so it carries the request state.
  assert_eq(response.parameter("state"), Some("caller-state"))
  assert_eq(response.mode, response_mode_query)
  assert_eq(response.parameter("code"), None)
}

///|
test "prompt=none needs both a session and a stored consent" {
  let engine = test_engine(Ref(1000L))
  let session = engine.open_session("demo-user")
  let missing_consent = engine
    .begin_session(
      prompt_request(Some("none"), None),
      "browser",
      Some(session.sid),
    )
    .unwrap()
  guard missing_consent is Denied(response) else {
    fail("expected an error response")
  }
  assert_eq(response.parameter("error"), Some("consent_required"))
  grant_consent(engine, session)
  let completed = engine
    .begin_session(
      prompt_request(Some("none"), None),
      "browser",
      Some(session.sid),
    )
    .unwrap()
  guard completed is CodeIssued(response) else { fail("expected a code") }
  assert_true(response.parameter("code") is Some(_))
}

///|
test "prompt=login asks for a password despite a valid session" {
  let engine = test_engine(Ref(1000L))
  let session = engine.open_session("demo-user")
  grant_consent(engine, session)
  assert_true(
    engine.begin_session(valid_request(), "browser", Some(session.sid))
    is Ok(CodeIssued(_)),
  )
  assert_true(
    engine.begin_session(
      prompt_request(Some("login"), None),
      "browser",
      Some(session.sid),
    )
    is Ok(NeedsLogin(_)),
  )
  assert_true(
    engine.begin_session(
      prompt_request(Some("select_account"), None),
      "browser",
      Some(session.sid),
    )
    is Ok(NeedsLogin(_)),
  )
}

///|
test "prompt=consent asks again despite a stored consent" {
  let engine = test_engine(Ref(1000L))
  let session = engine.open_session("demo-user")
  grant_consent(engine, session)
  assert_true(
    engine.begin_session(valid_request(), "browser", Some(session.sid))
    is Ok(CodeIssued(_)),
  )
  assert_true(
    engine.begin_session(
      prompt_request(Some("consent"), None),
      "browser",
      Some(session.sid),
    )
    is Ok(NeedsConsent(_)),
  )
}

///|
test "max_age forces re-authentication once the session is older" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let session = engine.open_session("demo-user") // auth_time = 1000
  grant_consent(engine, session)
  now.val = 1005L
  assert_true(
    engine.begin_session(
      prompt_request(None, Some(10L)),
      "browser",
      Some(session.sid),
    )
    is Ok(CodeIssued(_)),
  )
  now.val = 1015L
  assert_true(
    engine.begin_session(
      prompt_request(None, Some(10L)),
      "browser",
      Some(session.sid),
    )
    is Ok(NeedsLogin(_)),
  )
  // Without max_age the same aged session still completes, so the trigger is
  // the parameter and not the elapsed time alone.
  assert_true(
    engine.begin_session(valid_request(), "browser", Some(session.sid))
    is Ok(CodeIssued(_)),
  )
}

///|
test "prompt=none reports login_required when max_age has expired" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let session = engine.open_session("demo-user")
  grant_consent(engine, session)
  now.val = 2000L
  let outcome = engine
    .begin_session(
      prompt_request(Some("none"), Some(60L)),
      "browser",
      Some(session.sid),
    )
    .unwrap()
  guard outcome is Denied(response) else { fail("expected an error response") }
  assert_eq(response.parameter("error"), Some("login_required"))
}

///|
test "unknown prompt values and negative max_age are request errors" {
  let engine = test_engine(Ref(1000L))
  for prompt in ["silent", "none login", "login none", "none consent", ""] {
    assert_true(
      engine.begin_session(prompt_request(Some(prompt), None), "browser", None)
      is Err({ error: "invalid_request", .. }),
    )
  }
  assert_true(
    engine.begin_session(prompt_request(None, Some(-1L)), "browser", None)
    is Err({ error: "invalid_request", .. }),
  )
  // A repeated value is still one value, not a combination.
  assert_true(
    engine.begin_session(
      prompt_request(Some("login login"), None),
      "browser",
      None,
    )
    is Ok(NeedsLogin(_)),
  )
}

///|
test "pushed authorization keeps prompt and max_age" {
  let engine = test_engine(Ref(1000L))
  let pushed = engine
    .push_authorization(
      prompt_request(Some("login consent"), Some(120L)),
      "demo-web",
    )
    .unwrap()
  guard pushed is { "request_uri": String(request_uri), .. } else {
    fail("expected a request_uri")
  }
  let restored = engine
    .consume_pushed_authorization(request_uri, Some("demo-web"))
    .unwrap()
  assert_eq(restored.prompt, Some("login consent"))
  assert_eq(restored.max_age, Some(120L))
}

///|
test "a request object can carry prompt and max_age" {
  let client = client_secret_jwt_client()
  let issuer = "https://id.example.com"
  let now = 1000L
  let base = jar_claims(
    client.client_id,
    issuer,
    "http://127.0.0.1:8083/callback",
    now,
    now + 300,
    None,
    "openid",
  )
  let claims = match base {
    Object(fields) => {
      fields["prompt"] = Json::string("login")
      fields["max_age"] = Json::number(120.0)
      Json::object(fields)
    }
    _ => base
  }
  let request = authorization_request_from_request_object(
    client,
    hs256_assertion(claims, "shared-jwt-key"),
    issuer,
    now,
  ).unwrap()
  assert_eq(request.prompt, Some("login"))
  assert_eq(request.max_age, Some(120L))
}
