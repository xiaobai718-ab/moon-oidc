///|
/// Issue one access token plus its refresh token through a code exchange.
fn issue_token_pair(
  engine : AuthorizationServer,
) -> (String, String, String) raise {
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected access and refresh tokens")
  }
  (access, refresh, code)
}

///|
test "refresh rotates the token and keeps the original scope" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let (_, refresh, _) = issue_token_pair(engine)
  let refreshed = engine.refresh(refresh, "demo-web").unwrap()
  guard refreshed
    is {
      "access_token": String(access),
      "refresh_token": String(rotated),
      "scope": String(scope),
      ..
    } else {
    fail("expected a rotated token pair")
  }
  assert_true(rotated != refresh)
  assert_eq(scope, "openid profile offline_access")
  assert_true(engine.userinfo(access) is Ok(_))
  // The rotated-out token is spent.
  assert_true(
    engine.refresh(refresh, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "refresh token replay revokes the whole family" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let (_, refresh, _) = issue_token_pair(engine)
  let second = engine.refresh(refresh, "demo-web").unwrap()
  guard second
    is { "refresh_token": String(rotated), "access_token": String(access2), .. } else {
    fail("expected rotation")
  }
  // Presenting the already used token is treated as theft.
  assert_true(
    engine.refresh(refresh, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
  // The whole family is gone, including the freshly rotated token.
  assert_true(
    engine.refresh(rotated, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
  assert_true(engine.userinfo(access2) is Err({ error: "invalid_token", .. }))
}

///|
test "refresh cannot widen scope or cross clients" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let (_, refresh, _) = issue_token_pair(engine)
  assert_true(
    engine.refresh(refresh, "demo-web", scope=Some("openid profile email"))
    is Err({ error: "invalid_scope", .. }),
  )
  // The failed attempt did not spend the token.
  assert_true(engine.refresh(refresh, "demo-web") is Ok(_))
  let (_, other_refresh, _) = issue_token_pair(engine)
  assert_true(
    engine.refresh(other_refresh, "other")
    is Err({ error: "invalid_client", .. }),
  )
  // A narrower scope is allowed.
  let (_, narrow_refresh, _) = issue_token_pair(engine)
  let narrowed = engine
    .refresh(narrow_refresh, "demo-web", scope=Some("openid"))
    .unwrap()
  guard narrowed is { "scope": String(scope), .. } else {
    fail("expected scope")
  }
  assert_eq(scope, "openid")
}

///|
test "refresh honours expiry and reports unknown tokens" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let (_, refresh, _) = issue_token_pair(engine)
  now.val = 1000L + refresh_lifetime + 1L
  assert_true(
    engine.refresh(refresh, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
  assert_true(
    engine.refresh("no-such-token", "demo-web")
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "revocation removes access and refresh grants for the owning client only" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let (access, refresh, _) = issue_token_pair(engine)
  // Another client cannot revoke it.
  engine.revoke(access, "other")
  assert_true(engine.userinfo(access) is Ok(_))
  engine.revoke(access, "demo-web")
  assert_true(engine.userinfo(access) is Err(_))
  // Revoking the refresh token kills the family.
  let (access2, refresh2, _) = issue_token_pair(engine)
  engine.revoke(refresh2, "demo-web")
  assert_true(engine.userinfo(access2) is Err(_))
  assert_true(
    engine.refresh(refresh2, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
  ignore(refresh)
}

///|
test "introspection answers only the owning client and reports inactive tokens" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let (access, refresh, _) = issue_token_pair(engine)
  let mine = engine.introspect(access, "demo-web")
  guard mine
    is {
      "active": True,
      "client_id": String(client),
      "sub": String(subject),
      "scope": String(scope),
      ..
    } else {
    fail("expected an active answer")
  }
  assert_eq(client, "demo-web")
  assert_eq(subject, "demo-user")
  assert_eq(scope, "openid profile offline_access")
  // A different client sees an inactive answer, even for a live token.
  assert_true(engine.introspect(access, "other") is { "active": False, .. })
  // The refresh token introspects as a refresh token while still unused.
  assert_true(
    engine.introspect(refresh, "demo-web")
    is { "active": True, "token_type": String(kind), .. } &&
    kind == "refresh_token",
  )
  assert_true(
    engine.introspect("unknown", "demo-web") is { "active": False, .. },
  )
  // After revocation the answer flips.
  engine.revoke(access, "demo-web")
  assert_true(engine.introspect(access, "demo-web") is { "active": False, .. })
}

///|
test "refresh grants survive a snapshot and restore" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let (access, refresh, _) = issue_token_pair(engine)
  let restarted = test_engine(now)
  match restarted.restore(engine.snapshot()) {
    Ok(_) => ()
    Err(error) => fail("restore failed: " + error)
  }
  assert_true(restarted.userinfo(access) is Ok(_))
  let rotated = restarted.refresh(refresh, "demo-web").unwrap()
  guard rotated is { "refresh_token": String(next), .. } else {
    fail("expected rotation after restore")
  }
  // Replay detection still applies to the restored family.
  assert_true(
    restarted.refresh(refresh, "demo-web")
    is Err({ error: "invalid_grant", .. }),
  )
  assert_true(
    restarted.refresh(next, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
}
