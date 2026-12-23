///|
fn s6_engine(now : Ref[Int64], captured : Ref[Json]) -> AuthorizationServer {
  let count = Ref(0)
  // Upstream Client#includeSid(): a sid claim needs both a backchannel logout URI
  // and backchannel_logout_session_required, so this client asks for the session id.
  let provider = Provider::new(
    "https://id.example.com",
    [{ ..demo_client(), backchannel_logout_session_required: true, }],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s6-id-" + count.val.to_string()
    },
    sign=claims => {
      captured.val = claims
      claims.stringify()
    },
  )
}

///|
test "session sid is bound into code and refresh ID tokens" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let engine = s6_engine(now, captured)
  let session = engine.open_session("demo-user")
  let request = refresh_request()
  let outcome = engine
    .begin_session(request, "browser", Some(session.sid))
    .unwrap()
  guard outcome is NeedsConsent(id) else { fail("expected consent") }
  let response = engine.approve(id, "browser", consent=true).unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", request.redirect_uri, verifier)
    .unwrap()
  guard tokens is { "refresh_token": String(refresh), .. } else {
    fail("expected a refresh token")
  }
  guard captured.val is Object(fields) else { fail("expected claims") }
  assert_eq(fields.get("sid"), Some(Json::string(session.sid)))
  engine.refresh(refresh, "demo-web").unwrap() |> ignore
  guard captured.val is Object(refreshed) else { fail("expected claims") }
  assert_eq(refreshed.get("sid"), Some(Json::string(session.sid)))
}

///|
test "backchannel logout token carries the session and ends it" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let engine = s6_engine(now, captured)
  let session = engine.open_session("demo-user")
  let token = engine.logout_token("demo-web", session.sid, "demo-user").unwrap()
  assert_false(token.is_empty())
  guard captured.val is Object(fields) else { fail("expected claims") }
  assert_eq(fields.get("iss"), Some(Json::string("https://id.example.com")))
  assert_eq(fields.get("aud"), Some(Json::string("demo-web")))
  assert_eq(fields.get("sub"), Some(Json::string("demo-user")))
  assert_eq(fields.get("sid"), Some(Json::string(session.sid)))
  guard fields.get("events") is Some(Object(events)) else {
    fail("expected logout events")
  }
  assert_true(
    events.contains("http://schemas.openid.net/event/backchannel-logout"),
  )
  engine.close_session(session.sid)
  assert_true(engine.session(session.sid) is None)
}
