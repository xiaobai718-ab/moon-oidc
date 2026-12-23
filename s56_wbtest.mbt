///|
/// S56: access token serialization (upstream `configuration.formats`).
/// MoonOIDC keeps JWT access tokens as its default and lets a deployment select
/// opaque tokens with `formats.accessToken`; opaque grants live in the store like
/// every other issued grant.

///|
test "formats configuration selects opaque access tokens and validates values" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "formats": {"accessToken": "opaque", "bitsOfOpaqueRandomness": 384},
    #| "clients": [], "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_eq(provider.formats().access_token(), "opaque")
  assert_eq(provider.formats().bits_of_opaque_randomness(), 384)
  let defaults = load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [], \"users\": []}",
      None,
    )
    .unwrap()
    .provider()
  assert_eq(defaults.formats().access_token(), "opaque")
  assert_eq(defaults.formats().bits_of_opaque_randomness(), 256)
  let bad_mode = "{\"issuer\":\"https://id.example.com\",\"clients\":[],\"users\":[],\"formats\":{\"accessToken\":\"mac\"}}"
  assert_true(load_config(bad_mode, None) is Err(InvalidConfig(_)))
  let bad_bits = "{\"issuer\":\"https://id.example.com\",\"clients\":[],\"users\":[],\"formats\":{\"bitsOfOpaqueRandomness\":8}}"
  assert_true(load_config(bad_bits, None) is Err(InvalidConfig(_)))
  let bad_shape = "{\"issuer\":\"https://id.example.com\",\"clients\":[],\"users\":[],\"formats\":[]}"
  assert_true(load_config(bad_shape, None) is Err(InvalidConfig(_)))
}

///|
test "an opaque client-credentials token never calls the JWT signer" {
  let client = {
    ..demo_client(),
    // Upstream gates client_credentials on grant_types alone.
    grant_types: ["authorization_code", "refresh_token", "client_credentials"],
    auth_method: client_auth_basic,
    secret_hash: Some(
      hash_password("client-secret", b"0123456789abcdef", iterations=10_000),
    ),
    jwks: [],
  }
  let formats = Formats::new(
    access_token=Some("opaque"),
    bits_of_opaque_randomness=Some(384),
  ).unwrap()
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    formats~,
    features=Features::all_enabled(),
  ).unwrap()
  let count = Ref(0)
  let sign_calls = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "opaque-part-" + count.val.to_string()
    },
    sign=claims => {
      sign_calls.val += 1
      claims.stringify()
    },
  )
  let tokens = engine
    .client_credentials(
      "demo-web",
      Some("openid profile"),
      client_secret=Some("client-secret"),
    )
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  assert_eq(sign_calls.val, 0)
  // ceil(384 / 6) = 64 base64url characters assembled from the engine entropy.
  assert_eq(access.length(), 64)
  assert_false(access.contains("{"))
  assert_true(engine.introspect(access, "demo-web") is { "active": True, .. })
}

///|
test "an opaque code-flow access token works with UserInfo, refresh and introspection" {
  let formats = Formats::new(access_token=Some("opaque")).unwrap()
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    formats~,
    features=Features::all_enabled(),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s56-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected access and refresh tokens")
  }
  assert_false(access.contains("{"))
  assert_true(
    engine.userinfo(access).unwrap() is { "sub": String("demo-user"), .. },
  )
  assert_true(
    engine.introspect(access, "demo-web")
    is { "active": True, "sub": String("demo-user"), .. },
  )
  assert_true(
    engine.refresh(refresh, "demo-web").unwrap()
    is { "access_token": String(_), .. },
  )
}
