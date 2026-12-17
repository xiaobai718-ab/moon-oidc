///|
/// A consumed code must not come back after a restart: the snapshot taken after
/// consumption is what a restarted process would load.
test "consumed code does not survive a restart" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let code = issue_code(engine)
  let consumed = engine.consume(code)
  assert_true(consumed is Some(_))
  // The host persists here; the in-memory ticket is lost with the process.
  let snapshot = engine.snapshot()
  let restarted = test_engine(now)
  match restarted.restore(snapshot) {
    Ok(_) => ()
    Err(error) => fail("restore failed: " + error)
  }
  assert_true(
    restarted.exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "live access tokens and replay tombstones survive a restart" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  let restarted = test_engine(now)
  match restarted.restore(engine.snapshot()) {
    Ok(_) => ()
    Err(error) => fail("restore failed: " + error)
  }
  // The token still works after a restart...
  assert_true(restarted.userinfo(access) is Ok(_))
  // ...and a replayed code still revokes it, so the tombstone persisted.
  assert_true(
    restarted.exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    is Err(_),
  )
  assert_true(restarted.userinfo(access) is Err({ error: "invalid_token", .. }))
}

///|
test "a corrupt state document is rejected instead of silently reset" {
  let engine = test_engine(Ref(1000L))
  assert_true(engine.restore(Json::null()) is Err(_))
  assert_true(engine.restore({ "version": Json::number(1) }) is Err(_))
  assert_true(
    engine.restore({
      "version": Json::number(4),
      "codes": Json::array([]),
      "access": Json::array([]),
      "used": Json::array([]),
    })
    is Err(_),
  )
  // A version 2 shell with no grants is valid and applies nothing.
  assert_true(
    engine.restore({
      "version": Json::number(2),
      "codes": Json::array([]),
      "access": Json::array([]),
      "used": Json::array([]),
      "refresh": Json::array([]),
      "access_family": Json::array([]),
    })
    is Ok(_),
  )
  let malformed : Json = {
    "version": Json::number(1),
    "codes": Json::array([
      { "code": Json::string("c"), "subject": Json::string("u") },
    ]),
    "access": Json::array([]),
    "used": Json::array([]),
  }
  assert_true(engine.restore(malformed) is Err(_))
  // Nothing was partially applied: every collection is still empty.
  assert_true(
    engine.snapshot()
    is {
      "codes": Array(codes),
      "access": Array(access),
      "used": Array(used),
      ..
    } &&
    codes.is_empty() &&
    access.is_empty() &&
    used.is_empty(),
  )
}

///|
test "snapshot keeps per-client and per-user bindings" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let code = issue_code(engine)
  let restarted = test_engine(now)
  match restarted.restore(engine.snapshot()) {
    Ok(_) => ()
    Err(error) => fail("restore failed: " + error)
  }
  // The restored code still checks its client and redirect bindings.
  assert_true(
    restarted.exchange(code, "other", valid_request().redirect_uri, verifier)
    is Err(_),
  )
  assert_true(
    restarted.exchange(
      code, "demo-web", "https://evil.example/callback", verifier,
    )
    is Err(_),
  )
}

///|
/// An engine whose ids carry a prefix, so two engines can share a store without
/// their random identifiers colliding.
fn shared_store_engine(
  now : Ref[Int64],
  store : Store,
  prefix : String,
) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      prefix + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    store~,
  )
}

///|
/// The store, not a process-local map, holds every grant: a code issued by one
/// engine is consumed and redeemed by another, and the replay tombstone is
/// visible to the issuer too.
test "two engines sharing one store see the same grants" {
  let store = memory_store()
  let now = Ref(1000L)
  let engine_a = shared_store_engine(now, store, "shared-a-")
  let engine_b = shared_store_engine(now, store, "shared-b-")
  let code = issue_code(engine_a)
  let tokens = engine_b
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  // Both engines resolve the token from the shared store.
  assert_true(engine_a.userinfo(access) is Ok(_))
  assert_true(engine_b.userinfo(access) is Ok(_))
  // A cannot consume the code B already used: the tombstone lives in the store.
  assert_true(engine_a.consume(code) is None)
}

///|
/// A second Store implementation: values are wrapped in a JSON envelope before
/// reaching the backing store, and every port call is traced. The engine only
/// sees the Store interface, so swapping this in must not require engine changes.
fn tracing_store(base : Store, calls : Array[String]) -> Store {
  let note = name => calls.push(name)
  {
    get: key => {
      note("get")
      match (base.get)(key) {
        Some({ "payload": value, .. }) => Some(value)
        _ => None
      }
    },
    put: (key, value) => {
      note("put")
      (base.put)(key, { "payload": value })
    },
    delete: key => {
      note("delete")
      (base.delete)(key)
    },
    take: key => {
      note("take")
      match (base.take)(key) {
        Some({ "payload": value, .. }) => Some(value)
        _ => None
      }
    },
    list: kind => {
      note("list")
      (base.list)(kind)
    },
  }
}

///|
/// The protocol flow runs unchanged on a different Store implementation, and the
/// trace proves the engine went through the injected port rather than a private
/// in-process map.
test "the engine runs unchanged on another store implementation" {
  let now = Ref(1000L)
  let calls : Array[String] = []
  let store = tracing_store(memory_store(), calls)
  let engine = shared_store_engine(now, store, "traced-")
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected access and refresh tokens")
  }
  assert_true(engine.userinfo(access) is Ok(_))
  let rotated = engine.refresh(refresh, "demo-web").unwrap()
  guard rotated is { "access_token": String(new_access), .. } else {
    fail("expected a rotated access token")
  }
  assert_true(engine.userinfo(new_access) is Ok(_))
  engine.revoke(new_access, "demo-web")
  // Every operation the engine relies on was served by this Store.
  for operation in ["get", "put", "delete", "take", "list"] {
    assert_true(calls.contains(operation))
  }
}
