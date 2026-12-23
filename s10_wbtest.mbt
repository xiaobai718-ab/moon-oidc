///|
/// S10: a rejected authorization request still belongs to its client, so the
/// error travels back through the registered redirect_uri (RFC 6749 §4.1.2.1)
/// once the client and that redirect_uri are trusted — and is shown locally
/// when they are not.

///|
test "an untrusted client or redirect is answered locally" {
  let engine = test_engine(Ref(1000L))
  assert_true(
    engine.authorize(
      { ..valid_request(), client_id: "nobody", },
      "browser",
      None,
    )
    is Err(Untrusted({ error: "invalid_request", .. })),
  )
  assert_true(
    engine.authorize(
      { ..valid_request(), redirect_uri: "http://127.0.0.1:9999/callback", },
      "browser",
      None,
    )
    is Err(Untrusted({ error: "invalid_request", .. })),
  )
}

///|
test "a parameter error is reported through the trusted redirect_uri" {
  let engine = test_engine(Ref(1000L))
  let outcome = engine.authorize(
    { ..valid_request(), scope: "openid admin", },
    "browser",
    None,
  )
  guard outcome is Err(Reported(response, error)) else {
    fail("expected a reported error")
  }
  assert_eq(error.error, "invalid_scope")
  assert_eq(response.parameter("error"), Some("invalid_scope"))
  assert_eq(response.parameter("state"), Some("caller-state"))
  assert_eq(response.parameter("code"), None)
  assert_eq(response.redirect_uri, valid_request().redirect_uri)
  assert_eq(response.mode, response_mode_query)
  // A malformed prompt used to surface as a local 400 page; it is a request
  // error of a trusted client like any other.
  let bad_prompt = engine.authorize(
    prompt_request(Some("silent"), None),
    "browser",
    None,
  )
  guard bad_prompt is Err(Reported(response, error)) else {
    fail("expected a reported error")
  }
  assert_eq(error.error, "invalid_request")
  assert_eq(response.parameter("error"), Some("invalid_request"))
  assert_eq(response.parameter("state"), Some("caller-state"))
}

///|
test "a rejected request answers where its response type expects" {
  let engine = test_engine(Ref(1000L))
  let implicit = engine.authorize(
    { ..valid_request(), response_type: "code token unknown", },
    "browser",
    None,
  )
  guard implicit is Err(Reported(response, error)) else {
    fail("expected a reported error")
  }
  assert_eq(error.error, "unsupported_response_type")
  // The response type is not one this profile knows, so the error goes to the
  // query component.
  assert_eq(response.mode, response_mode_query)
  let bad_mode = engine.authorize(
    {
      ..valid_request(),
      response_type: "code id_token",
      response_mode: Some("query"),
    },
    "browser",
    None,
  )
  guard bad_mode is Err(Reported(response, _)) else {
    fail("expected a reported error")
  }
  // An illegal response_mode cannot dictate where its own error is delivered.
  assert_eq(response.mode, response_mode_fragment)
  let no_nonce = engine.authorize(
    { ..valid_request(), response_type: "code id_token", nonce: None, },
    "browser",
    None,
  )
  guard no_nonce is Err(Reported(response, error)) else {
    fail("expected a reported error")
  }
  assert_eq(error.error, "invalid_request")
  assert_eq(response.mode, response_mode_fragment)
}

///|
test "an accepted request still starts through authorize" {
  let engine = test_engine(Ref(1000L))
  let session = engine.open_session("demo-user")
  assert_true(
    engine.authorize(valid_request(), "browser", Some(session.sid))
    is Ok(NeedsConsent(_)),
  )
  // `prompt=none` is a decision, not a failure, so it keeps its own outcome.
  assert_true(
    engine.authorize(
      prompt_request(Some("none"), None),
      "browser",
      Some(session.sid),
    )
    is Ok(Denied(_)),
  )
}

///|
test "begin_session keeps reporting rejections as error values" {
  let engine = test_engine(Ref(1000L))
  assert_true(
    engine.begin_session(
      { ..valid_request(), scope: "openid admin", },
      "browser",
      None,
    )
    is Err({ error: "invalid_scope", .. }),
  )
  assert_true(
    engine.begin_session(valid_request(), "browser", None) is Ok(NeedsLogin(_)),
  )
}

///|
test "a missing required parameter is invalid_request, not a local error" {
  let engine = test_engine(Ref(1000L))
  for
    request in [
      { ..valid_request(), response_type: "", },
      { ..valid_request(), scope: "", },
      { ..valid_request(), code_challenge: "", },
      { ..valid_request(), code_challenge_method: "", },
    ] {
    guard engine.authorize(request, "browser", None)
      is Err(Reported(response, error)) else {
      fail("expected a reported error")
    }
    assert_eq(error.error, "invalid_request")
    assert_true(error.error_description.has_suffix("is required"))
    assert_eq(response.parameter("error"), Some("invalid_request"))
    assert_eq(response.parameter("state"), Some("caller-state"))
  }
}

///|
test "missing and malformed values keep different codes" {
  let engine = test_engine(Ref(1000L))
  // Present but outside the profile, so it is not an "is required" failure.
  assert_true(
    engine.authorize(
      { ..valid_request(), response_type: "code bogus", },
      "browser",
      None,
    )
    is Err(Reported(_, { error: "unsupported_response_type", .. })),
  )
}

///|
test "a missing client_id or redirect_uri stays local" {
  let engine = test_engine(Ref(1000L))
  // Without a trusted redirect target there is nowhere to report to.
  assert_true(
    engine.authorize({ ..valid_request(), client_id: "", }, "browser", None)
    is Err(Untrusted({ error_description: "client_id is required", .. })),
  )
  // Upstream's allowOmittingSingleRegisteredRedirectUri defaults to true, so a
  // client with one registered URI may omit it; with the switch off (or more
  // than one URI) the omission stays a local error.
  assert_true(
    engine.authorize({ ..valid_request(), redirect_uri: "", }, "browser", None)
    is Ok(_),
  )
  let strict_provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    allow_omitting_single_registered_redirect_uri=false,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let strict = AuthorizationServer::new(
    strict_provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "strict-test-id",
    sign=claims => claims.stringify(),
  )
  assert_true(
    strict.authorize({ ..valid_request(), redirect_uri: "", }, "browser", None)
    is Err(Untrusted({ error_description: "redirect_uri is required", .. })),
  )
}
