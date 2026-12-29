///|
fn s2_engine(now : Ref[Int64], captured : Ref[Json]) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    hybrid_provider(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s2-id-" + count.val.to_string()
    },
    sign=claims => {
      captured.val = claims
      claims.stringify()
    },
  )
}

///|
fn s2_request(
  response_type : String,
  response_mode : String?,
) -> AuthorizationRequest {
  { ..valid_request(), response_type, response_mode, }
}

///|
test "hybrid responses carry the requested front-channel artifacts" {
  let cases = [
    ("code", false, false),
    ("code id_token", true, false),
    ("code token", false, true),
    ("code id_token token", true, true),
  ]
  for case in cases {
    let (response_type, want_id_token, want_access_token) = case
    let now = Ref(1000L)
    let captured = Ref(Json::null())
    let engine = s2_engine(now, captured)
    let id = engine
      .begin(s2_request(response_type, Some(response_mode_fragment)), "browser")
      .unwrap()
    let response = engine
      .login(id, "browser", Some("demo-user"), consent=true)
      .unwrap()
    assert_eq(response.mode, response_mode_fragment)
    let code = response.parameter("code").unwrap()
    assert_eq(response.parameter("id_token") is Some(_), want_id_token)
    assert_eq(response.parameter("access_token") is Some(_), want_access_token)
    if want_id_token {
      guard captured.val is Object(fields) else {
        fail("expected ID Token claims")
      }
      assert_eq(fields.get("c_hash"), Some(Json::string(hash_half(code))))
      assert_eq(fields.get("nonce"), Some(Json::string("caller-nonce")))
      if want_access_token {
        let token = response.parameter("access_token").unwrap()
        assert_eq(fields.get("at_hash"), Some(Json::string(hash_half(token))))
      } else {
        assert_false(fields.contains("at_hash"))
      }
    }
    if want_access_token {
      let token = response.parameter("access_token").unwrap()
      assert_true(engine.userinfo(token) is Ok(_))
      assert_true(
        engine.introspect(token, "demo-web") is { "active": True, .. },
      )
    }
    // A hybrid response still returns an ordinary authorization code.
    assert_true(
      engine.exchange(code, "demo-web", valid_request().redirect_uri, verifier)
      is Ok(_),
    )
  }
}

///|
test "response_mode is preserved for form_post and denied consent" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let engine = s2_engine(now, captured)
  let request = s2_request("code token", Some(response_mode_form_post))
  let denied_id = engine.begin(request, "browser").unwrap()
  let denied = engine
    .login(denied_id, "browser", Some("demo-user"), consent=false)
    .unwrap()
  assert_eq(denied.mode, response_mode_form_post)
  assert_eq(denied.parameter("error"), Some("access_denied"))
  assert_eq(denied.parameter("code"), None)
  assert_eq(denied.parameter("state"), Some("caller-state"))
  let id = engine.begin(request, "browser").unwrap()
  let approved = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(approved.mode, response_mode_form_post)
  assert_true(approved.parameter("code") is Some(_))
  assert_true(approved.parameter("access_token") is Some(_))
}

///|
test "stored consent completes a hybrid request without a prompt" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let engine = s2_engine(now, captured)
  let session = engine.open_session("demo-user")
  let first = engine
    .begin_session(valid_request(), "browser", Some(session.sid))
    .unwrap()
  guard first is NeedsConsent(id) else { fail("expected consent") }
  engine.approve(id, "browser", consent=true).unwrap() |> ignore
  let outcome = engine
    .begin_session(
      s2_request("code id_token", None),
      "browser",
      Some(session.sid),
    )
    .unwrap()
  guard outcome is CodeIssued(response) else {
    fail("expected an immediate hybrid response")
  }
  assert_eq(response.mode, response_mode_fragment)
  assert_true(response.parameter("code") is Some(_))
  assert_true(response.parameter("id_token") is Some(_))
}

///|
fn hash_half(value : String) -> String {
  let digest = @sha2.hash(@utf8.encode(value), kind=Sha256)
  @base64.encode(digest[:digest.length() / 2], padding=false, url_safe=true)
}
