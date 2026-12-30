///|
fn ciba_context_engine(now : Ref[Int64]) -> AuthorizationServer {
  let client = { ..ciba_client(), backchannel_logout_session_required: true, }
  let provider = match
    Provider::new(
      "https://id.example.com",
      [client],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
      rar_types=["urn:example:payment"],
    ) {
    Ok(provider) => provider
    Err(error) => abort(error.message())
  }
  let count = Ref(0)
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "ciba-context-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
test "CIBA context nonce claims and RAR survive approval into issued tokens" {
  let now = Ref(1000L)
  let engine = ciba_context_engine(now)
  let details : Array[Json] = [{ "type": "urn:example:payment", "amount": 5 }]
  let claims_parameter = "{\"id_token\":{\"name\":{\"essential\":true}}}"
  let request = match
    engine.backchannel_authenticate(
      "demo-web",
      Some("openid profile offline_access"),
      login_hint=Some("demo-user"),
      nonce=Some("ciba-nonce-1"),
      claims=Some(claims_parameter),
      authorization_details=details,
    ) {
    Ok(document) => document
    Err(error) => fail("authenticate: " + error.error_description)
  }
  guard request is { "auth_req_id": String(id), .. } else {
    fail("missing auth_req_id")
  }
  assert_true(
    engine.ciba_token(id, "demo-web")
    is Err({ error: "authorization_pending", .. }),
  )
  // The approval result cannot expand scopes, resources or authorization details.
  assert_true(
    engine.ciba_approve(id, "demo-user", now.val, consent=true, scopes=[
      "openid", "profile", "offline_access", "email",
    ])
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    engine.ciba_approve(id, "demo-user", now.val, consent=true, resources=[
      "https://api.example.com",
    ])
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    engine.ciba_approve(id, "demo-user", now.val, consent=true, rar=[
      { "type": "urn:example:payment", "amount": 500 },
    ])
    is Err({ error: "invalid_request", .. }),
  )
  // A narrowing result is accepted and stored with the request.
  assert_true(
    engine.ciba_approve(
      id,
      "demo-user",
      now.val,
      consent=true,
      acr=Some("urn:example:acr:gold"),
      amr=["pwd", "otp"],
      session_uid=Some("ciba-session-uid"),
      rar=details,
    )
    is Ok(PollOnly),
  )
  now.val = 1010L
  let tokens = match engine.ciba_token(id, "demo-web") {
    Ok(tokens) => tokens
    Err(error) => fail("token: " + error.error_description)
  }
  guard tokens
    is {
      "access_token": String(_),
      "id_token": String(id_token),
      "authorization_details": Array(issued_details),
      ..
    } else {
    fail("expected access token, ID token and authorization_details")
  }
  assert_eq(
    issued_details.map(detail => detail.stringify()),
    details.map(detail => detail.stringify()),
  )
  let claims = @json.parse(id_token) catch { _ => fail("ID token claims") }
  guard claims is Object(claims_fields) else { fail("claims object") }
  assert_eq(claims_fields.get("nonce"), Some(Json::string("ciba-nonce-1")))
  assert_eq(
    claims_fields.get("acr"),
    Some(Json::string("urn:example:acr:gold")),
  )
  assert_eq(
    claims_fields.get("amr"),
    Some(Json::array([Json::string("pwd"), Json::string("otp")])),
  )
  // The client registered a backchannel logout URI with session_required.
  assert_eq(claims_fields.get("sid"), Some(Json::string("ciba-session-uid")))
  assert_eq(claims_fields.get("name"), Some(Json::string("Alice (test)")))
}

///|
test "CIBA result without openid is refused at the token endpoint" {
  let now = Ref(1000L)
  let engine = ciba_context_engine(now)
  let request = engine
    .backchannel_authenticate(
      "demo-web",
      Some("openid profile"),
      login_hint=Some("demo-user"),
    )
    .unwrap()
  guard request is { "auth_req_id": String(id), .. } else {
    fail("missing auth_req_id")
  }
  // Approval narrows away the requested openid scope.
  assert_true(
    engine.ciba_approve(id, "demo-user", now.val, consent=true, scopes=[
      "profile",
    ])
    is Ok(PollOnly),
  )
  assert_true(
    engine.ciba_token(id, "demo-web") is Err({ error: "access_denied", .. }),
  )
}

///|
test "CIBA rejects malformed claims and unsupported authorization details" {
  let now = Ref(1000L)
  let engine = ciba_context_engine(now)
  assert_true(
    engine.backchannel_authenticate(
      "demo-web",
      Some("openid"),
      login_hint=Some("demo-user"),
      claims=Some("{not-json"),
    )
    is Err(_),
  )
  assert_true(
    engine.backchannel_authenticate(
      "demo-web",
      Some("openid"),
      login_hint=Some("demo-user"),
      authorization_details=[{ "type": "urn:example:unknown" }],
    )
    is Err({ error: "invalid_authorization_details", .. }),
  )
}
