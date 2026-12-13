///|
/// S34: the store port with more than one backend. Each adapter is checked against the
/// same contract, so "replaceable" is something the suite verifies rather than
/// something the comment claims.

///|
/// The integer a record carries under `n`, or -1 when it is missing.
fn record_n(value : Json?) -> Int32 {
  match value {
    Some({ "n": Number(n, ..), .. }) => n.to_int()
    _ => -1
  }
}

///|
/// What every backend of the port must do.
fn store_contract(store : Store) -> Unit raise {
  // Keys are namespaced: two kinds never see each other, and listing is per kind.
  (store.put)(store_key("code", "a"), { "n": 1 })
  (store.put)(store_key("code", "b"), { "n": 2 })
  (store.put)(store_key("refresh", "a"), { "n": 3 })
  assert_eq(record_n((store.get)(store_key("code", "a"))), 1)
  assert_eq(record_n((store.get)(store_key("code", "missing"))), -1)
  assert_eq((store.list)("code"), [
    store_key("code", "a"),
    store_key("code", "b"),
  ])
  assert_eq(store.count("code"), 2)
  assert_eq(store.count("refresh"), 1)
  // A put overwrites the record it names.
  (store.put)(store_key("code", "a"), { "n": 9 })
  assert_eq(record_n((store.get)(store_key("code", "a"))), 9)
  // `take` is read-and-remove, and only the first caller gets the value.
  assert_eq(record_n((store.take)(store_key("code", "a"))), 9)
  assert_eq((store.take)(store_key("code", "a")), None)
  assert_false(store.has(store_key("code", "a")))
  // Deleting what is not there is not an error, and clearing one kind leaves the
  // others alone.
  (store.delete)(store_key("code", "b"))
  (store.delete)(store_key("code", "b"))
  assert_eq(store.count("code"), 0)
  assert_eq(store.count("refresh"), 1)
  store.clear("refresh")
  assert_eq(store.count("refresh"), 0)
}

///|
test "the memory store keeps the port's contract" {
  store_contract(memory_store())
}

///|
test "a journal store keeps the contract and can be replayed" {
  let (store, journal) = journal_store()
  store_contract(store)
  assert_true(journal.length() > 0)
  ignore(journal.drain())
  assert_true(journal.is_empty())
  // A sequence with an overwrite, a delete and a take that finds nothing: the log has
  // to reproduce exactly the state those operations left behind.
  (store.put)(store_key("code", "a"), { "n": 1 })
  (store.put)(store_key("code", "b"), { "n": 2 })
  (store.put)(store_key("code", "a"), { "n": 3 })
  (store.delete)(store_key("code", "b"))
  assert_eq((store.take)(store_key("code", "absent")), None)
  let ops = journal.drain()
  assert_eq(ops.length(), 4)
  let replay = memory_store()
  apply_journal(replay, ops)
  assert_eq(record_n((replay.get)(store_key("code", "a"))), 3)
  assert_eq(replay.count("code"), 1)
  assert_false(replay.has(store_key("code", "b")))
}

///|
test "a cache in front of a store composes" {
  // The durable half already holds a record, as if it came from an earlier process.
  let back = memory_store()
  (back.put)(store_key("code", "a"), { "n": 7 })
  let front = memory_store()
  let cache = cached_store(front, back)
  // A read falls through and fills the front.
  assert_eq(record_n((cache.get)(store_key("code", "a"))), 7)
  assert_true(front.has(store_key("code", "a")))
  // A write reaches both halves.
  (cache.put)(store_key("code", "b"), { "n": 8 })
  assert_eq(record_n((back.get)(store_key("code", "b"))), 8)
  // The listing is the union, without duplicates.
  assert_eq((cache.list)("code").length(), 2)
  // `take` removes from both, so a consumed grant cannot come back on the next read.
  assert_eq(record_n((cache.take)(store_key("code", "a"))), 7)
  assert_false(front.has(store_key("code", "a")))
  assert_false(back.has(store_key("code", "a")))
  // And the whole contract holds through the cache as well.
  store_contract(cached_store(memory_store(), memory_store()))
  let (journaled, journal) = journal_store()
  store_contract(cached_store(memory_store(), journaled))
  assert_true(journal.length() > 0)
}

///|
test "an engine runs on a journaled store and survives a replay" {
  let (store, journal) = journal_store()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s34-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    store~,
  )
  let session = engine.open_session("demo-user")
  let outcome = engine
    .begin_session(valid_request(), "browser", Some(session.sid))
    .unwrap()
  let id = match outcome {
    NeedsConsent(id) => id
    _ => fail("expected a consent interaction")
  }
  let response = engine.approve(id, "browser", consent=true).unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  let access = match tokens {
    { "access_token": String(access), .. } => access
    _ => fail("expected an access token")
  }
  // The journal holds the whole flow. Replaying it into an empty store gives a second
  // engine the same state, so the grant is still there.
  let ops = journal.drain()
  assert_true(ops.length() > 0)
  let restored_store = memory_store()
  apply_journal(restored_store, ops)
  let restored = AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "s34-restored",
    sign=claims => claims.stringify(),
    store=restored_store,
  )
  assert_true(restored.introspect(access, "demo-web") is { "active": true, .. })
}
