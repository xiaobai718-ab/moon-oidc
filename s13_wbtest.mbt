///|
/// S13: JARM — the whole authorization response travels as a signed JWT in a
/// single `response` parameter, delivered by the plain mode it names.

///|
fn jarm_engine(
  now : Ref[Int64],
  captured : Ref[Json],
  envelope : Ref[Json],
) -> AuthorizationServer {
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s13-id-" + count.val.to_string()
    },
    sign=claims => {
      captured.val = claims
      "token-" + claims.stringify()
    },
  )
  engine.set_response_signer(claims => {
    envelope.val = claims
    "jarm-" + claims.stringify()
  })
  engine
}

///|
test "a jwt response mode seals the code flow response" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let envelope = Ref(Json::null())
  let engine = jarm_engine(now, captured, envelope)
  let id = engine
    .begin({ ..valid_request(), response_mode: Some("query.jwt"), }, "browser")
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  // The signed response still travels in the query component.
  assert_eq(response.mode, response_mode_query)
  guard response.parameters is [("response", jwt)] else {
    fail("expected a single response parameter")
  }
  assert_true(jwt.has_prefix("jarm-"))
  assert_eq(response.parameter("code"), None)
  guard envelope.val is Object(fields) else { fail("expected sealed claims") }
  assert_eq(fields.get("iss"), Some(Json::string("https://id.example.com")))
  assert_eq(fields.get("aud"), Some(Json::string("demo-web")))
  assert_eq(fields.get("state"), Some(Json::string("caller-state")))
  assert_true(fields.contains("iat") && fields.contains("exp"))
  guard fields.get("code") is Some(String(code)) else {
    fail("expected a code claim")
  }
  // The sealed code is an ordinary authorization code.
  assert_true(
    engine.exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    is Ok(_),
  )
}

///|
test "a sealed hybrid response carries the front-channel artifacts" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let envelope = Ref(Json::null())
  let engine = jarm_engine(now, captured, envelope)
  let request : AuthorizationRequest = {
    ..valid_request(),
    response_type: "code id_token",
    response_mode: Some("fragment.jwt"),
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(response.mode, response_mode_fragment)
  guard response.parameters is [("response", _)] else {
    fail("expected a single response parameter")
  }
  guard envelope.val is Object(fields) else { fail("expected sealed claims") }
  assert_true(fields.contains("code") && fields.contains("id_token"))
  // `nonce` lives inside the ID Token, not in the response envelope.
  assert_eq(fields.get("state"), Some(Json::string("caller-state")))
  // The ID Token keeps using the token signer; only the envelope is sealed.
  guard captured.val is Object(token_claims) else {
    fail("expected ID Token claims from the token signer")
  }
  assert_true(token_claims.contains("auth_time"))
}

///|
test "form_post.jwt delivers the sealed response by form" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let envelope = Ref(Json::null())
  let engine = jarm_engine(now, captured, envelope)
  let id = engine
    .begin(
      { ..valid_request(), response_mode: Some("form_post.jwt"), },
      "browser",
    )
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(response.mode, response_mode_form_post)
  assert_true(response.parameter("response") is Some(_))
}

///|
test "a denied consent is sealed too" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let envelope = Ref(Json::null())
  let engine = jarm_engine(now, captured, envelope)
  let request : AuthorizationRequest = {
    ..valid_request(),
    response_type: "code id_token",
    response_mode: Some("jwt"),
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=false)
    .unwrap()
  // Bare `jwt` means the signed form of the hybrid default.
  assert_eq(response.mode, response_mode_fragment)
  guard envelope.val is Object(fields) else { fail("expected sealed claims") }
  assert_eq(fields.get("error"), Some(Json::string("access_denied")))
  assert_eq(fields.get("state"), Some(Json::string("caller-state")))
  assert_false(fields.contains("code"))
}

///|
test "a rejection keeps the JARM channel when the mode was illegal" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let envelope = Ref(Json::null())
  let engine = jarm_engine(now, captured, envelope)
  // query.jwt cannot carry a hybrid response.
  let outcome = engine.authorize(
    {
      ..valid_request(),
      response_type: "code id_token",
      response_mode: Some("fragment.jwt"),
      scope: "openid admin",
    },
    "browser",
    None,
  )
  guard outcome is Err(Reported(response, error)) else {
    fail("expected a reported error")
  }
  assert_eq(error.error, "invalid_scope")
  assert_eq(response.mode, response_mode_fragment)
  guard response.parameters is [("response", _)] else {
    fail("a JARM client should still receive a sealed error")
  }
  guard envelope.val is Object(fields) else { fail("expected sealed claims") }
  assert_eq(fields.get("error"), Some(Json::string("invalid_scope")))
  assert_eq(fields.get("state"), Some(Json::string("caller-state")))
}

///|
test "query.jwt is refused for a hybrid response type" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let envelope = Ref(Json::null())
  let engine = jarm_engine(now, captured, envelope)
  let outcome = engine.authorize(
    {
      ..valid_request(),
      response_type: "code id_token",
      response_mode: Some("query.jwt"),
    },
    "browser",
    None,
  )
  guard outcome is Err(Reported(response, error)) else {
    fail("expected a reported error")
  }
  assert_eq(error.error, "invalid_request")
  // The illegal mode is replaced by the signed default for that response type.
  assert_eq(response.mode, response_mode_fragment)
  assert_true(response.parameter("response") is Some(_))
}
