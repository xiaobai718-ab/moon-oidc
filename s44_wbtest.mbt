///|
/// S47: one `claims` parser for both endpoints (OIDC Core 5.5). `/userinfo` used to carry
/// its own copy of the parser, so the two entry points disagreed about perfectly ordinary
/// documents — a malformed `id_token` member was ignored here and refused there, and a `null`
/// member was refused here and understood there.

///|
test "both endpoints accept and refuse the same claims documents" {
  let engine = test_engine(Ref(1000L))
  let access = s14_token(engine)
  // Documents that cannot be parsed, including one whose only defect is inside the member
  // that does not even apply at `/userinfo`.
  for
    raw in [
      "not json", "[]", "{\"userinfo\": []}", "{\"userinfo\": {\"name\": 1}}", "{\"id_token\": 5}",
      "{\"userinfo\": {\"name\": {\"essential\": \"yes\"}}}",
    ] {
    assert_true(
      engine.userinfo(access, claims=Some(raw))
      is Err({ error: "invalid_request", .. }),
    )
  }
  // Documents that parse: the authorization endpoint takes them (it only records the
  // request), and `/userinfo` answers them.
  let session = engine.open_session("demo-user")
  for
    raw in [
      "{}", "{\"userinfo\": {}}", "{\"userinfo\": null}", "{\"userinfo\": {\"name\": null}}",
      "{\"id_token\": {\"email\": null}}",
    ] {
    assert_true(
      engine.begin_session(
        valid_request(),
        "browser",
        Some(session.sid),
        claims=Some(raw),
      )
      is Ok(_),
    )
    assert_true(engine.userinfo(access, claims=Some(raw)) is Ok(_))
  }
}

///|
test "an empty member asks for nothing, so the scoped claims still come back" {
  let engine = test_engine(Ref(1000L))
  let access = s14_token(engine)
  let plain = engine.userinfo(access).unwrap().stringify()
  // An empty member is "nothing requested", not "request nothing": the answer stays the
  // claim set the token's scopes produce.
  for raw in ["{}", "{\"userinfo\": {}}", "{\"userinfo\": null}"] {
    assert_eq(
      engine.userinfo(access, claims=Some(raw)).unwrap().stringify(),
      plain,
    )
  }
  // The `id_token` member shapes the ID Token; it does not narrow this answer.
  assert_eq(
    engine
    .userinfo(access, claims=Some("{\"id_token\":{\"email\":null}}"))
    .unwrap()
    .stringify(),
    plain,
  )
  // Naming a claim does narrow: only what was named comes back, and `sub` always does.
  let narrowed = match
    engine.userinfo(access, claims=Some("{\"userinfo\":{\"sub\":null}}")) {
    Ok(claims) => claims
    Err(error) => fail("expected claims, got " + error.error)
  }
  guard narrowed is Object(fields) else { fail("expected claims") }
  assert_eq(fields.get("sub"), Some(Json::string("demo-user")))
  assert_false(fields.contains("name"))
}
