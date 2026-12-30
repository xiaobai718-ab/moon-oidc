///|
fn lifecycle_engine(now : Ref[Int64]) -> AuthorizationServer {
  let provider = Provider::new(
    "https://id.example.com",
    [
      demo_client(),
      {
        ..demo_client(),
        client_id: "demo-app-2",
        redirect_uris: ["http://127.0.0.1:8081/callback"],
      },
    ],
    session_bound_tokens=true,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let count = Ref(0)
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "life-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
test "session identifier rotation keeps uid, other tokens and persistence" {
  let now = Ref(1000L)
  let engine = lifecycle_engine(now)
  let session = engine.open_session("demo-user")
  assert_true(session.uid != session.sid)
  let request = {
    ..valid_request(),
    scope: "openid profile offline_access",
    prompt: Some("consent"),
  }
  let outcome = engine
    .begin_session(request, "browser", Some(session.sid))
    .unwrap()
  let id = match outcome {
    NeedsConsent(id) => id
    _ => fail("expected consent interaction")
  }
  let response = engine.approve(id, "browser", consent=true).unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", request.redirect_uri, verifier)
    .unwrap()
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected access and refresh tokens")
  }
  let authorization = match
    engine.session_authorization(session.sid, "demo-web") {
    Some(authorization) => authorization
    None => fail("expected per-client authorization")
  }
  assert_eq(authorization.sid, session.sid)
  // Record a real grant on the per-client authorization so logout can revoke it.
  let grant = match engine.new_grant("demo-user", "demo-web") {
    Ok(grant) => grant
    Err(_) => fail("expected grant creation")
  }
  let grant_id = match engine.save_grant(grant) {
    Ok(id) => id
    Err(_) => fail("expected grant save")
  }
  ignore(
    engine.ensure_session_authorization(
      session.sid,
      "demo-web",
      grant_id=Some(grant_id),
    ),
  )
  assert_true(engine.find_grant(grant_id) is Some(_))
  let rotated = match engine.reset_session_identifier(session.sid) {
    Some(rotated) => rotated
    None => fail("expected identifier reset")
  }
  assert_eq(rotated.uid, session.uid)
  assert_true(rotated.sid != session.sid)
  // The old browser identifier no longer opens the session, while the stable
  // uid and per-client authorization still resolve.
  assert_true(engine.session(session.sid) is None)
  assert_true(engine.session(rotated.sid) is Some(_))
  assert_true(engine.session_by_uid(session.uid) is Some(_))
  match engine.session_authorization(rotated.sid, "demo-web") {
    Some(after) => assert_eq(after.sid, authorization.sid)
    None => fail("client authorization lost on identifier rotation")
  }
  // Tokens issued before rotation stay valid because they resolve through the
  // stable uid alias, and refresh still works.
  assert_true(engine.userinfo(access) is Ok(_))
  assert_true(engine.refresh(refresh, "demo-web") is Ok(_))
  // A snapshot restores the uid index and aliases, not just the record.
  let snapshot = engine.snapshot()
  let restarted = lifecycle_engine(now)
  match restarted.restore(snapshot) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_true(restarted.session(rotated.sid) is Some(_))
  assert_true(restarted.session(session.sid) is None)
  assert_true(restarted.session_by_uid(session.uid) is Some(_))
  assert_true(restarted.userinfo(access) is Ok(_))
  // With session-bound tokens, ending the session also revokes its grants.
  restarted.close_session(rotated.sid)
  assert_true(restarted.session_by_uid(session.uid) is None)
  assert_true(restarted.find_grant(grant_id) is None)
  assert_true(restarted.userinfo(access) is Err({ error: "invalid_token", .. }))
  assert_true(
    restarted.refresh(refresh, "demo-web")
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "session touch refreshes lifetime and unknown or expired sessions are absent" {
  let now = Ref(1000L)
  let engine = lifecycle_engine(now)
  let session = engine.open_session("demo-user")
  let lifetime = Ttl::default().session()
  assert_eq(session.expires, 1000L + lifetime)
  now.val = 1100L
  let touched = match engine.touch_session(session.sid) {
    Some(touched) => touched
    None => fail("expected session touch to succeed")
  }
  assert_eq(touched.uid, session.uid)
  assert_eq(touched.expires, 1100L + lifetime)
  assert_true(engine.touch_session("missing-session") is None)
  now.val = 1100L + lifetime
  assert_true(engine.session(session.sid) is None)
  assert_true(engine.touch_session(session.sid) is None)
}

///|
test "session authorizations isolate single-client logout and transient sessions persist" {
  let now = Ref(1000L)
  let engine = lifecycle_engine(now)
  let session = engine.open_session("demo-user", remember=false)
  assert_true(session.transient)
  assert_true(
    engine.ensure_session_authorization(
      session.sid,
      "demo-web",
      grant_id=Some("grant-a"),
    )
    is Some(_),
  )
  assert_true(
    engine.ensure_session_authorization(
      session.sid,
      "demo-app-2",
      grant_id=Some("grant-b"),
    )
    is Some(_),
  )
  let updated = match engine.logout_session_client(session.sid, "demo-web") {
    Some(updated) => updated
    None => fail("expected single-client logout to update the session")
  }
  assert_eq(updated.uid, session.uid)
  assert_true(updated.sid != session.sid)
  assert_true(engine.session(session.sid) is None)
  assert_true(engine.session_authorization(updated.sid, "demo-web") is None)
  match engine.session_authorization(updated.sid, "demo-app-2") {
    Some(authorization) => {
      assert_eq(authorization.sid, session.sid)
      assert_eq(authorization.grant_id, Some("grant-b"))
    }
    None => fail("other client's authorization was lost")
  }
  // Transient flag and authorization metadata survive a snapshot round trip.
  let snapshot = engine.snapshot()
  let restarted = lifecycle_engine(now)
  match restarted.restore(snapshot) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  let restored = match restarted.session(updated.sid) {
    Some(restored) => restored
    None => fail("restored session missing")
  }
  assert_true(restored.transient)
  assert_eq(restored.uid, session.uid)
  assert_true(
    restarted.session_authorization(updated.sid, "demo-app-2") is Some(_),
  )
}
