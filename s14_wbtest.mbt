///|
/// S14: the UserInfo `scope` parameter (OIDC Core 5.3.1) narrows the answer and
/// reports a token that is too narrow instead of silently returning less.

///|
fn s14_token(engine : AuthorizationServer) -> String raise {
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  access
}

///|
test "userinfo narrows its claims to the requested scope" {
  let engine = test_engine(Ref(1000L))
  let access = s14_token(engine)
  // The token was issued for `openid profile`.
  let full = engine.userinfo(access).unwrap()
  guard full is Object(claims) else { fail("expected claims") }
  assert_true(claims.contains("name"))
  assert_false(claims.contains("email"))
  let narrowed = engine.userinfo(access, scope=Some("openid")).unwrap()
  guard narrowed is Object(narrowed_claims) else { fail("expected claims") }
  assert_eq(narrowed_claims.get("sub"), Some(Json::string("demo-user")))
  assert_false(narrowed_claims.contains("name"))
  // Asking for a subset in a different order still selects the same claims.
  let reordered = engine.userinfo(access, scope=Some("profile openid")).unwrap()
  guard reordered is Object(reordered_claims) else { fail("expected claims") }
  assert_true(reordered_claims.contains("name"))
}

///|
test "userinfo rejects a scope the token was not granted" {
  let engine = test_engine(Ref(1000L))
  let access = s14_token(engine)
  guard engine.userinfo(access, scope=Some("openid email")) is Err(error) else {
    fail("expected insufficient_scope")
  }
  assert_eq(error.error, "insufficient_scope")
  // The name of the missing scope is what lets a client ask for a wider token.
  assert_true(error.error_description.has_suffix(": email"))
  assert_true(
    engine.userinfo(access, scope=Some("email"))
    is Err({ error: "insufficient_scope", .. }),
  )
}

///|
test "userinfo rejects a malformed scope parameter" {
  let engine = test_engine(Ref(1000L))
  let access = s14_token(engine)
  // A quote is outside the scope-token character set.
  assert_true(
    engine.userinfo(access, scope=Some("openid\"profile"))
    is Err({ error: "invalid_request", .. }),
  )
  // An empty value is a request error, not "no narrowing".
  assert_true(
    engine.userinfo(access, scope=Some(" "))
    is Err({ error: "invalid_request", .. }),
  )
  // The token itself must still carry openid, whatever the parameter says.
  assert_true(engine.userinfo(access, scope=Some("profile")) is Ok(_))
}

///|
test "userinfo returns only the claims the caller asked for" {
  let engine = test_engine(Ref(1000L))
  let access = s14_token(engine)
  // `sub` always comes back, whatever was requested.
  let only_sub = engine
    .userinfo(access, claims=Some("{\"userinfo\":{\"email\":null}}"))
    .unwrap()
  guard only_sub is Object(fields) else { fail("expected claims") }
  assert_eq(fields.get("sub"), Some(Json::string("demo-user")))
  assert_false(fields.contains("name"))
  // A claim the token's scopes do not cover is simply absent.
  assert_false(fields.contains("email"))
  let name_only = engine
    .userinfo(
      access,
      claims=Some(
        "{\"userinfo\": {\"name\": {\"essential\": true}}, \"id_token\": {\"email\": null}}",
      ),
    )
    .unwrap()
  guard name_only is Object(named) else { fail("expected claims") }
  assert_true(named.contains("name"))
  assert_true(named.contains("sub"))
  // An essential claim that cannot be produced is an error, not silence.
  assert_true(
    engine.userinfo(
      access,
      claims=Some("{\"userinfo\":{\"email\":{\"essential\":true}}}"),
    )
    is Err({ error: "invalid_request", .. }),
  )
  for
    malformed in [
      "not json", "[]", "{\"userinfo\": []}", "{\"userinfo\": {\"name\": 1}}",
    ] {
    assert_true(
      engine.userinfo(access, claims=Some(malformed))
      is Err({ error: "invalid_request", .. }),
    )
  }
}
