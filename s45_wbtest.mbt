///|
/// S48: the refreshed ID Token (OIDC Core 12.2 / 5.5). Rotating a refresh token used to sign
/// an ID Token that had forgotten the `nonce` and the `claims` the client asked for, and it
/// signed one even when the narrowed scope no longer contained `openid`.

///|
/// Run the code flow once with the given `claims` parameter; return the refresh token and the
/// ID Token it was granted with. This engine signs claim sets as JSON, so a token reads back.
fn refresh_pair(
  engine : AuthorizationServer,
  claims : String?,
) -> (String, String) raise {
  let request = { ..refresh_request(), claims, }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", request.redirect_uri, verifier)
    .unwrap()
  guard tokens
    is { "refresh_token": String(refresh), "id_token": String(id_token), .. } else {
    fail("expected an ID Token and a refresh token")
  }
  (refresh, id_token)
}

///|
test "a refreshed ID Token repeats the nonce and the claims that were asked for" {
  let engine = test_engine(Ref(1000L))
  let (refresh, granted) = refresh_pair(
    engine,
    Some("{\"id_token\":{\"name\":null}}"),
  )
  // The authorization answered with the requested claim and the nonce it was sent.
  guard @json.parse(granted)
    is { "name": String(name), "nonce": String(nonce), .. } else {
    fail("expected the requested claim in the ID Token")
  }
  assert_eq(name, "Alice (test)")
  assert_eq(nonce, "caller-nonce")
  // Rotating signs again, and the answer carries an ID Token saying the same thing. The
  // client sends no nonce with a refresh, so this one can only come from the grant.
  let refreshed = engine.refresh(refresh, "demo-web").unwrap()
  guard refreshed is { "id_token": String(token), .. } else {
    fail("expected a refreshed ID Token")
  }
  guard @json.parse(token)
    is {
      "sub": String(subject),
      "name": String(repeated),
      "nonce": String(replayed_nonce),
      ..
    } else {
    fail("expected the refreshed ID Token to repeat the request")
  }
  assert_eq(subject, "demo-user")
  assert_eq(repeated, "Alice (test)")
  assert_eq(replayed_nonce, "caller-nonce")
}

///|
test "a refresh that drops openid carries no ID Token" {
  let engine = test_engine(Ref(1000L))
  let (refresh, _) = refresh_pair(engine, None)
  let narrowed = engine
    .refresh(refresh, "demo-web", scope=Some("profile"))
    .unwrap()
  // OIDC Core 12.2: the ID Token is optional, and upstream's `issueIdToken` returns nothing
  // when the scope has no `openid`, so this answer has none either.
  assert_false(narrowed is { "id_token": String(_), .. })
  assert_true(narrowed is { "scope": String("profile"), .. })
  // An answer that does keep `openid` still has one.
  let (refresh, _) = refresh_pair(engine, None)
  assert_true(
    engine.refresh(refresh, "demo-web") is Ok({ "id_token": String(_), .. }),
  )
}

///|
test "an essential claim the narrowed scope cannot supply refuses without spending the token" {
  let engine = test_engine(Ref(1000L))
  let (refresh, _) = refresh_pair(
    engine,
    Some("{\"id_token\":{\"name\":{\"essential\":true}}}"),
  )
  // `name` comes from the `profile` scope, so a refresh asking for `openid` alone cannot
  // produce it: the answer is refused instead of being quietly thinner.
  assert_true(
    engine.refresh(refresh, "demo-web", scope=Some("openid"))
    is Err({ error: "invalid_request", .. }),
  )
  // The refusal happened before rotation, so the client can retry with the grant it has.
  assert_true(
    engine.refresh(refresh, "demo-web") is Ok({ "id_token": String(_), .. }),
  )
}

///|
test "the claims and nonce survive a snapshot and restore" {
  let engine = test_engine(Ref(1000L))
  let (refresh, _) = refresh_pair(
    engine,
    Some("{\"id_token\":{\"name\":null}}"),
  )
  let restarted = test_engine(Ref(1000L))
  match restarted.restore(engine.snapshot()) {
    Ok(_) => ()
    Err(error) => fail("restore failed: " + error)
  }
  // A deployment that restarts still issues the same refreshed ID Token.
  let refreshed = restarted.refresh(refresh, "demo-web").unwrap()
  guard refreshed is { "id_token": String(token), .. } else {
    fail("expected a refreshed ID Token")
  }
  guard @json.parse(token)
    is { "name": String(name), "nonce": String(nonce), .. } else {
    fail("expected the restored grant to keep its claims and nonce")
  }
  assert_eq(name, "Alice (test)")
  assert_eq(nonce, "caller-nonce")
}
