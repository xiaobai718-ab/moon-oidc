///|
test "store keeps one kind per namespace" {
  let store = memory_store()
  (store.put)(store_key("codes", "a"), { "v": 1 })
  (store.put)(store_key("codes", "b"), { "v": 2 })
  (store.put)(store_key("access", "t"), { "v": 3 })
  assert_eq(store.count("codes"), 2)
  assert_eq(store.count("access"), 1)
  assert_true(store.has(store_key("codes", "a")))
  let value = (store.get)(store_key("codes", "b")).unwrap()
  assert_true(value is { "v": Number(2, ..), .. })
  // Listing is limited to the requested namespace.
  assert_eq((store.list)("codes"), [
    store_key("codes", "a"),
    store_key("codes", "b"),
  ])
}

///|
test "take consumes exactly once" {
  let store = memory_store()
  let key = store_key("codes", "once")
  (store.put)(key, Json::string("payload"))
  assert_eq((store.take)(key), Some(Json::string("payload")))
  assert_eq((store.take)(key), None)
  assert_false(store.has(key))
}

///|
test "put overwrites and delete removes" {
  let store = memory_store()
  let key = store_key("access", "token")
  (store.put)(key, Json::string("first"))
  (store.put)(key, Json::string("second"))
  assert_eq((store.get)(key), Some(Json::string("second")))
  (store.delete)(key)
  assert_eq((store.get)(key), None)
  // Deleting a missing key is not an error.
  (store.delete)(key)
}

///|
test "clear empties only its namespace" {
  let store = memory_store()
  (store.put)(store_key("codes", "a"), Json::number(1))
  (store.put)(store_key("sessions", "s"), Json::number(2))
  store.clear("codes")
  assert_eq(store.count("codes"), 0)
  assert_eq(store.count("sessions"), 1)
}

///|
test "a second store does not share records" {
  let first = memory_store()
  let second = memory_store()
  (first.put)(store_key("codes", "a"), Json::number(1))
  assert_false(second.has(store_key("codes", "a")))
}
