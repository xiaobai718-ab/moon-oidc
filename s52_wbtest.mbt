///|
/// A deployment whose refresh token rotation policy is supplied by the test.
fn rotation_engine(
  now : Ref[Int64],
  policy : ((RefreshTokenFacts) -> Bool)?,
) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    Provider::new(
      "https://id.example.com",
      [demo_client(), confidential_client()],
      rotate_refresh_token=policy,
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    ).unwrap(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "rotation-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// Issue one access token plus its refresh token for the confidential client.
fn confidential_pair(engine : AuthorizationServer) -> (String, String) raise {
  let code = confidential_code(engine)
  let tokens = engine
    .exchange(
      code,
      "confidential-app",
      "http://127.0.0.1:8082/callback",
      verifier,
      client_secret=Some("client-secret"),
    )
    .unwrap()
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected access and refresh tokens")
  }
  (access, refresh)
}

///|
test "refresh token facts match upstream policy arithmetic" {
  let base : RefreshTokenFacts = {
    issued_at: 1000L,
    initial_issued_at: 1000L,
    expires_at: 1000L + refresh_lifetime,
    rotations: 0,
    client_id: "demo-web",
    public_client: true,
    sender_constrained: false,
    now: 1000L,
  }
  // Public, unconstrained tokens rotate on every use — even after a year.
  assert_true(default_rotate_refresh_token(base))
  assert_true(
    default_rotate_refresh_token({
      ..base,
      now: 1000L + refresh_chain_max_lifetime,
    }),
  )
  // A sender-constrained token follows the confidential branches instead.
  let constrained = { ..base, sender_constrained: true, }
  assert_eq(constrained.total_lifetime(), 0L)
  assert_eq(constrained.ttl_percentage_passed(), 0L)
  assert_false(default_rotate_refresh_token(constrained))
  // 70% of the lifetime is the rotation point.
  let just_before = {
    ..constrained,
    now: 1000L + 70L * refresh_lifetime / 100L - 1L,
  }
  assert_eq(just_before.ttl_percentage_passed(), 69L)
  assert_false(default_rotate_refresh_token(just_before))
  let at_threshold = {
    ..constrained,
    now: 1000L + 70L * refresh_lifetime / 100L,
  }
  assert_eq(at_threshold.ttl_percentage_passed(), 70L)
  assert_true(default_rotate_refresh_token(at_threshold))
  // A chain older than a year stops rotating before its token reaches 70%.
  let old_chain = {
    ..constrained,
    initial_issued_at: 1000L,
    issued_at: 1000L + refresh_chain_max_lifetime - 10L,
    expires_at: 1000L + refresh_chain_max_lifetime - 10L + refresh_lifetime,
    now: 1000L + refresh_chain_max_lifetime,
  }
  assert_eq(old_chain.total_lifetime(), refresh_chain_max_lifetime)
  assert_eq(old_chain.ttl_percentage_passed(), 0L)
  assert_false(default_rotate_refresh_token(old_chain))
  // Never past 100%.
  assert_eq(
    { ..base, now: 1000L + refresh_lifetime + 999L, }.ttl_percentage_passed(),
    100L,
  )
}

///|
test "default rotation policy rotates public clients and keeps confidential tokens until 70%" {
  let now = Ref(1000L)
  let engine = mixed_engine(now)
  // A public client rotates on the first use.
  let (_, web_refresh, _) = issue_token_pair(engine)
  let web = engine.refresh(web_refresh, "demo-web").unwrap()
  guard web is { "refresh_token": String(next), .. } else {
    fail("expected a rotated public refresh token")
  }
  assert_true(next != web_refresh)
  // A confidential client keeps the presented token while it is young enough
  // that the upstream default policy does not rotate it.
  let (_, confidential) = confidential_pair(engine)
  let first = engine
    .refresh(
      confidential,
      "confidential-app",
      client_secret=Some("client-secret"),
    )
    .unwrap()
  guard first is { "refresh_token": String(same), .. } else {
    fail("expected the presented refresh token back")
  }
  assert_eq(same, confidential)
  now.val = 1000L + 69L * refresh_lifetime / 100L
  let second = engine
    .refresh(
      confidential,
      "confidential-app",
      client_secret=Some("client-secret"),
    )
    .unwrap()
  guard second is { "refresh_token": String(same_again), .. } else {
    fail("expected no rotation before the threshold")
  }
  assert_eq(same_again, confidential)
  // At 70% of its lifetime the token rotates: the presented one is spent.
  now.val = 1000L + 70L * refresh_lifetime / 100L
  let third = engine
    .refresh(
      confidential,
      "confidential-app",
      client_secret=Some("client-secret"),
    )
    .unwrap()
  guard third is { "refresh_token": String(rotated), .. } else {
    fail("expected rotation at the threshold")
  }
  assert_true(rotated != confidential)
  assert_true(
    engine.refresh(
      confidential,
      "confidential-app",
      client_secret=Some("client-secret"),
    )
    is Err({ error: "invalid_grant", .. }),
  )
  // Replaying the spent token revoked the family, including the replacement.
  assert_true(
    engine.refresh(
      rotated,
      "confidential-app",
      client_secret=Some("client-secret"),
    )
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "a rotated public refresh token keeps the expiry the chain started with" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let (_, refresh, _) = issue_token_pair(engine)
  let first = engine.refresh(refresh, "demo-web").unwrap()
  guard first is { "refresh_token": String(next), .. } else {
    fail("expected a rotated refresh token")
  }
  // Rotating near the original expiry still succeeds, because public clients
  // rotate every use...
  now.val = 1000L + refresh_lifetime - 5L
  let second = engine.refresh(next, "demo-web").unwrap()
  guard second is { "refresh_token": String(last), .. } else {
    fail("expected another rotation")
  }
  // ...but the chain is not extended: it ends where the first token ended.
  now.val = 1000L + refresh_lifetime + 1L
  assert_true(
    engine.refresh(last, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "a configured rotate_refresh_token callback replaces the default policy" {
  let now = Ref(1000L)
  // Rotate only the confidential client's very first refresh.
  let engine = rotation_engine(
    now,
    Some(facts => facts.client_id == "confidential-app" && facts.rotations == 0),
  )
  let (_, confidential) = confidential_pair(engine)
  let first = engine
    .refresh(
      confidential,
      "confidential-app",
      client_secret=Some("client-secret"),
    )
    .unwrap()
  guard first is { "refresh_token": String(rotated), .. } else {
    fail("expected the callback to allow rotation")
  }
  assert_true(rotated != confidential)
  // The rotated token is now at rotations = 1, so the callback declines and
  // the same value comes back on every further use.
  let second = engine
    .refresh(rotated, "confidential-app", client_secret=Some("client-secret"))
    .unwrap()
  guard second is { "refresh_token": String(same), .. } else {
    fail("expected a kept refresh token")
  }
  assert_eq(same, rotated)
  // The public client is outside the callback's condition, so the default
  // policy no longer applies to it either.
  let (_, web_refresh, _) = issue_token_pair(engine)
  let web = engine.refresh(web_refresh, "demo-web").unwrap()
  guard web is { "refresh_token": String(web_same), .. } else {
    fail("expected the kept web refresh token")
  }
  assert_eq(web_same, web_refresh)
}

///|
test "a rotate_refresh_token policy that declines never spends the token" {
  let now = Ref(1000L)
  let engine = rotation_engine(now, Some(_ => false))
  let (_, refresh, _) = issue_token_pair(engine)
  for _ in 0..<3 {
    let refreshed = engine.refresh(refresh, "demo-web").unwrap()
    guard refreshed is { "refresh_token": String(same), .. } else {
      fail("expected the token to stay valid")
    }
    assert_eq(same, refresh)
  }
  // Not spent, so introspection still reports it active.
  assert_true(
    engine.introspect(refresh, "demo-web")
    is { "active": True, "token_type": String(kind), .. } &&
    kind == "refresh_token",
  )
}

///|
test "the configuration file reads rotate_refresh_token" {
  let base =
    #|{"issuer": "https://id.example.com",
    #| "clients": [
    #|   {"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1:8080/callback"], "scopes": ["openid", "profile"]}],
    #| "users": []}
  let facts : RefreshTokenFacts = {
    issued_at: 1000L,
    initial_issued_at: 1000L,
    expires_at: 1000L + refresh_lifetime,
    rotations: 0,
    client_id: "web",
    public_client: true,
    sender_constrained: false,
    now: 1000L,
  }
  let with_key = fn(value : String) -> String {
    base
    .split("\n")
    .collect()
    .map(line => {
      if line.contains("\"clients\"") {
        "\"rotate_refresh_token\": \{value},\n\{line}"
      } else {
        line.to_owned()
      }
    })
    .join("\n")
  }
  // Absent keeps the upstream default (a public client rotates).
  assert_true(
    load_config(base, None).unwrap().provider().rotate_refresh_token(facts),
  )
  // A literal boolean fixes the policy either way.
  assert_false(
    load_config(with_key("false"), None)
    .unwrap()
    .provider()
    .rotate_refresh_token(facts),
  )
  let confidential_facts = { ..facts, public_client: false, }
  assert_true(
    load_config(with_key("true"), None)
    .unwrap()
    .provider()
    .rotate_refresh_token(confidential_facts),
  )
  // Anything else is a configuration error.
  assert_true(load_config(with_key("\"yes\""), None) is Err(InvalidConfig(_)))
}
