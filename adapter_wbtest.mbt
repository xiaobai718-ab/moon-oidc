///|
fn suspending_factory(base : AdapterFactory) -> AdapterFactory {
  fn(model : String) -> AsyncAdapter {
    let inner = base(model)
    {
      model,
      upsert: async fn(id, payload, expires_in) {
        @async.sleep(1)
        (inner.upsert)(id, payload, expires_in)
      },
      find: async fn(id) {
        @async.sleep(1)
        (inner.find)(id)
      },
      find_by_uid: async fn(uid) {
        @async.sleep(1)
        (inner.find_by_uid)(uid)
      },
      find_by_user_code: async fn(user_code) {
        @async.sleep(1)
        (inner.find_by_user_code)(user_code)
      },
      consume: async fn(id) {
        @async.sleep(1)
        (inner.consume)(id)
      },
      destroy: async fn(id) {
        @async.sleep(1)
        (inner.destroy)(id)
      },
      revoke_by_grant_id: async fn(grant_id) {
        @async.sleep(1)
        (inner.revoke_by_grant_id)(grant_id)
      },
    }
  }
}

///|
fn failing_factory(model : String) -> AsyncAdapter {
  {
    model,
    upsert: fn(_, _, _) { Err("backend down") },
    find: fn(_) { Err("backend down") },
    find_by_uid: fn(_) { Err("backend down") },
    find_by_user_code: fn(_) { Err("backend down") },
    consume: fn(_) { Err("backend down") },
    destroy: fn(_) { Err("backend down") },
    revoke_by_grant_id: fn(_) { Err("backend down") },
  }
}

///|
fn adapter_ok(result : Result[Unit, String]) -> Unit {
  match result {
    Ok(_) => ()
    Err(reason) => abort(reason)
  }
}

///|
async test "adapter model separation, TTL, indexes, atomic consume and grant revocation" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let factory = space.factory(() => now.val)
  let sessions = factory(adapter_model_session)
  let device_codes = factory(adapter_model_device_code)
  let access_tokens = factory(adapter_model_access_token)
  let codes = factory(adapter_model_authorization_code)
  adapter_ok(
    (sessions.upsert)(
      "s1",
      {
        "jti": Json::string("s1"),
        "uid": Json::string("uid-1"),
        "accountId": Json::string("demo-user"),
      },
      Some(30),
    ),
  )
  match (sessions.find_by_uid)("uid-1") {
    Ok(Some(payload)) =>
      assert_eq(adapter_json_field(payload, "jti"), Some(Json::string("s1")))
    _ => fail("expected session by uid")
  }
  assert_true((codes.find_by_uid)("uid-1") is Ok(None))
  adapter_ok(
    (device_codes.upsert)(
      "d1",
      {
        "jti": Json::string("d1"),
        "userCode": Json::string("ABCD"),
        "grantId": Json::string("grant-1"),
      },
      Some(60),
    ),
  )
  match (device_codes.find_by_user_code)("ABCD") {
    Ok(Some(payload)) =>
      assert_eq(adapter_json_field(payload, "jti"), Some(Json::string("d1")))
    _ => fail("expected device code by user code")
  }
  assert_true((codes.find_by_user_code)("ABCD") is Ok(None))
  adapter_ok(
    (access_tokens.upsert)(
      "at1",
      { "jti": Json::string("at1"), "grantId": Json::string("grant-1") },
      None,
    ),
  )
  adapter_ok(
    (codes.upsert)(
      "c1",
      { "jti": Json::string("c1"), "grantId": Json::string("grant-1") },
      Some(120),
    ),
  )
  adapter_ok((codes.consume)("c1"))
  assert_true((codes.consume)("c1") is Err("already consumed"))
  match (codes.find)("c1") {
    Ok(Some(payload)) =>
      assert_true(
        adapter_json_field(payload, "consumed") is Some(Number(_, ..)),
      )
    _ => fail("expected consumed marker on find")
  }
  // Expiry is enforced by the adapter.
  now.val = 1030L
  assert_true((sessions.find_by_uid)("uid-1") is Ok(None))
  assert_true((sessions.find)("s1") is Ok(None))
  // revokeByGrantId removes every grant member across models and cleans indexes.
  adapter_ok((access_tokens.revoke_by_grant_id)("grant-1"))
  assert_true((access_tokens.find)("at1") is Ok(None))
  assert_true((device_codes.find)("d1") is Ok(None))
  assert_true((device_codes.find_by_user_code)("ABCD") is Ok(None))
  assert_true((codes.find)("c1") is Ok(None))
  // destroy removes remaining records.
  adapter_ok((sessions.destroy)("s1"))
}

///|
async test "adapter snapshot restores TTL, consumption state and indexes atomically" {
  let now = Ref(2000L)
  let space = AdapterSpace::new()
  let factory = space.factory(() => now.val)
  let codes = factory(adapter_model_authorization_code)
  let sessions = factory(adapter_model_session)
  adapter_ok(
    (codes.upsert)("code-1", { "jti": Json::string("code-1") }, Some(100)),
  )
  adapter_ok((codes.consume)("code-1"))
  adapter_ok(
    (sessions.upsert)(
      "sess-1",
      { "jti": Json::string("sess-1"), "uid": Json::string("uid-9") },
      Some(100),
    ),
  )
  let snapshot = space.snapshot()
  let restored = AdapterSpace::new()
  match restored.restore(snapshot) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  let restored_factory = restored.factory(() => now.val)
  let restored_codes = restored_factory(adapter_model_authorization_code)
  let restored_sessions = restored_factory(adapter_model_session)
  assert_true((restored_codes.consume)("code-1") is Err("already consumed"))
  match (restored_sessions.find_by_uid)("uid-9") {
    Ok(Some(payload)) =>
      assert_eq(
        adapter_json_field(payload, "jti"),
        Some(Json::string("sess-1")),
      )
    _ => fail("uid index did not survive restore")
  }
  // Corrupt snapshots are refused without replacing valid state.
  let corrupt : Json = {
    "entries": Json::array([{ "model": Json::string("Session") }]),
  }
  assert_true(restored.restore(corrupt) is Err(_))
  now.val = 2001L
  assert_true((restored_sessions.find_by_uid)("uid-9") is Ok(Some(_)))
  now.val = 2100L
  assert_true((restored_sessions.find)("sess-1") is Ok(None))
}

///|
async test "suspending adapter completes login, code exchange and refresh without duplicate consumption" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
    adapter_factory=Some(suspending_factory(space.factory(() => now.val))),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "adapter-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let session = engine.open_session("demo-user")
  adapter_ok(engine.save_session_adapter(session.sid))
  match engine.touch_session_adapter(session.sid) {
    Ok(Some(touched)) => assert_eq(touched.uid, session.uid)
    _ => fail("touch via adapter failed")
  }
  let sessions = space.factory(() => now.val)(adapter_model_session)
  assert_true((sessions.find)(session.sid) is Ok(Some(_)))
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
  adapter_ok(engine.mirror_authorization_response(response))
  let code_adapter = space.factory(() => now.val)(
    adapter_model_authorization_code,
  )
  assert_true((code_adapter.find)(code) is Ok(Some(_)))
  let ticket = match engine.consume_code_adapter(code) {
    Ok(Some(ticket)) => ticket
    _ => fail("expected adapter-backed code consumption")
  }
  // A second attempt cannot consume or redeem the same code.
  assert_true(engine.consume_code_adapter(code) is Ok(None))
  let tokens = engine
    .redeem(ticket, "demo-web", request.redirect_uri, verifier)
    .unwrap()
  adapter_ok(engine.mirror_tokens_adapter(tokens))
  guard tokens is { "refresh_token": String(refresh), .. } else {
    fail("expected refresh token")
  }
  let refresh_adapter = space.factory(() => now.val)(
    adapter_model_refresh_token,
  )
  assert_true((refresh_adapter.find)(refresh) is Ok(Some(_)))
  assert_true(engine.check_refresh_adapter(refresh) is Ok(true))
  let refreshed = engine.refresh(refresh, "demo-web").unwrap()
  adapter_ok(engine.mirror_tokens_adapter(refreshed))
  assert_true(engine.check_refresh_adapter(refresh) is Ok(false))
  guard refreshed is { "refresh_token": String(next_refresh), .. } else {
    fail("expected rotated refresh token")
  }
  assert_true((refresh_adapter.find)(next_refresh) is Ok(Some(_)))
  // Concurrent consumption through a suspending adapter succeeds exactly once.
  let concurrent_token = next_refresh
  let results = @async.all([
    async fn() { (refresh_adapter.consume)(concurrent_token) },
    async fn() { (refresh_adapter.consume)(concurrent_token) },
  ])
  let successes = results.filter(result => result is Ok(_)).length()
  let already_consumed = results
    .filter(result => result is Err("already consumed"))
    .length()
  assert_eq(successes, 1)
  assert_eq(already_consumed, 1)
}

///|
async test "adapter backend errors propagate from endpoint bridge helpers" {
  let now = Ref(1000L)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
    adapter_factory=Some(failing_factory),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "fail-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let session = engine.open_session("demo-user")
  assert_true(engine.save_session_adapter(session.sid) is Err("backend down"))
  assert_true(engine.touch_session_adapter(session.sid) is Err("backend down"))
  let outcome = engine
    .begin_session(valid_request(), "browser", Some(session.sid))
    .unwrap()
  let id = match outcome {
    NeedsConsent(id) => id
    _ => fail("expected consent interaction")
  }
  let response = engine.approve(id, "browser", consent=true).unwrap()
  assert_true(
    engine.mirror_authorization_response(response) is Err("backend down"),
  )
  let code = response.parameter("code").unwrap()
  assert_true(engine.consume_code_adapter(code) is Err("backend down"))
  assert_true(
    engine.check_refresh_adapter("refresh-token") is Err("backend down"),
  )
}

///|
fn adapter_json_field(json : Json, name : String) -> Json? {
  match json {
    Object(fields) => fields.get(name)
    _ => None
  }
}

///|
async test "remaining adapter models support dedicated models and atomic replay detection" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let factory = space.factory(() => now.val)
  let replay = factory(adapter_model_replay_detection)
  adapter_ok(
    (replay.upsert)(
      "jti-1",
      { "jti": Json::string("jti-1"), "kind": Json::string("ReplayDetection") },
      Some(10),
    ),
  )
  assert_true(
    (replay.upsert)(
      "jti-1",
      { "jti": Json::string("jti-1"), "kind": Json::string("ReplayDetection") },
      Some(10),
    )
    is Err("replay detected"),
  )
  now.val = 1010L
  adapter_ok(
    (replay.upsert)(
      "jti-1",
      { "jti": Json::string("jti-1"), "kind": Json::string("ReplayDetection") },
      Some(10),
    ),
  )
  let preauth = factory(adapter_model_pre_authorized_code)
  adapter_ok(
    (preauth.upsert)(
      "code-1",
      { "jti": Json::string("code-1"), "grantId": Json::string("g-1") },
      Some(30),
    ),
  )
  assert_true((preauth.find)("code-1") is Ok(Some(_)))
  adapter_ok((preauth.consume)("code-1"))
  assert_true((preauth.consume)("code-1") is Err("already consumed"))
  let cc = factory(adapter_model_client_credentials)
  adapter_ok(
    (cc.upsert)(
      "cc-1",
      { "jti": Json::string("cc-1"), "grantId": Json::string("g-1") },
      Some(30),
    ),
  )
  assert_true((cc.find)("cc-1") is Ok(Some(_)))
  adapter_ok((cc.revoke_by_grant_id)("g-1"))
  assert_true((cc.find)("cc-1") is Ok(None))
}
