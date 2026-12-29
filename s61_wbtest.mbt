///|
/// S61: configuration parity additions: clockTolerance, clientAuthMethods,
/// scopes/claims mapping, clientBasedCORS callback, claims value/values and the
/// authorization resume route.

///|
test "clockTolerance is configurable and bounds assertion skew" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "clockTolerance": 30,
    #| "clients": [], "users": []}
  let configured = load_config(json, None).unwrap().provider()
  assert_eq(configured.clock_tolerance(), 30L)
  let defaulted = load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [], \"users\": []}",
      None,
    )
    .unwrap()
    .provider()
  assert_eq(defaulted.clock_tolerance(), 15L)
  let negative =
    #|{"issuer": "https://id.example.com", "clockTolerance": -1,
    #| "clients": [], "users": []}
  assert_true(load_config(negative, None) is Err(InvalidConfig(_)))
  // Secret JWT assertions: an exp inside the tolerance is accepted; outside it is not.
  let provider = Provider::new(
    "https://id.example.com",
    [client_secret_jwt_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let audience = "https://id.example.com/token"
  let now = 1000L
  let inside = hs256_assertion(
    assertion_claims("secret-jwt-app", audience, now, "jti-skew-in", now - 10),
    "shared-jwt-key",
  )
  assert_true(
    accepts_assertion(provider, "secret-jwt-app", inside, audience, now),
  )
  let outside = hs256_assertion(
    assertion_claims("secret-jwt-app", audience, now, "jti-skew-out", now - 20),
    "shared-jwt-key",
  )
  assert_false(
    accepts_assertion(provider, "secret-jwt-app", outside, audience, now),
  )
  let strict = Provider::new(
    "https://id.example.com",
    [client_secret_jwt_client()],
    clock_tolerance=0L,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let inside_strict = hs256_assertion(
    assertion_claims(
      "secret-jwt-app",
      audience,
      now,
      "jti-skew-strict",
      now - 10,
    ),
    "shared-jwt-key",
  )
  assert_false(
    accepts_assertion(strict, "secret-jwt-app", inside_strict, audience, now),
  )
}

///|
test "clientAuthMethods configures accepted methods and discovery" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "clientAuthMethods": ["none"],
    #| "clients": [
    #|   {"client_id": "pub", "token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1:8080/callback"], "scopes": ["openid"]}
    #| ],
    #| "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_eq(provider.client_auth_methods(), ["none"])
  guard provider.metadata() is Object(fields) else { fail("metadata") }
  assert_eq(fields["token_endpoint_auth_methods_supported"], ["none"])
  let rejects_confidential =
    #|{"issuer": "https://id.example.com",
    #| "clientAuthMethods": ["none"],
    #| "clients": [
    #|   {"client_id": "conf", "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|    "scopes": ["openid"], "token_endpoint_auth_method": "client_secret_basic",
    #|    "client_secret_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA"}
    #| ],
    #| "users": []}
  assert_true(
    load_config(rejects_confidential, None) is Err(InvalidClient("conf")),
  )
  let unknown =
    #|{"issuer": "https://id.example.com", "clientAuthMethods": ["nope"],
    #| "clients": [], "users": []}
  assert_true(load_config(unknown, None) is Err(InvalidConfig(_)))
}

///|
test "scopes and claims mapping configure discovery and released claims" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "scopes": ["openid", "custom"],
    #| "claims": {
    #|   "openid": ["sub"],
    #|   "profile": ["email"],
    #|   "email": ["email"],
    #|   "iss": null,
    #|   "acr": null
    #| },
    #| "clients": [], "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_eq(provider.claims_for_scope("profile"), ["email"])
  assert_eq(provider.claims_for_scope("openid"), ["sub"])
  assert_eq(provider.global_claims(), ["iss", "acr"])
  let scopes = provider.scopes_supported()
  assert_true(scopes.contains("custom"))
  assert_true(scopes.contains("profile"))
  let supported = provider.claims_supported()
  assert_true(supported.contains("sub"))
  assert_true(supported.contains("email"))
  assert_true(supported.contains("acr"))
  guard provider.metadata() is Object(fields) else { fail("metadata") }
  assert_true(
    match fields.get("scopes_supported") {
      Some(Array(items)) =>
        items.any(item => item is String(value) && value == "custom")
      _ => false
    },
  )
  // The engine releases only the claims the configured mapping names.
  let account_provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    claims=Some({ "openid": ["sub"], "profile": ["email"] }),
    global_claims=Some([]),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = AuthorizationServer::new(
    account_provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "s61-id",
    sign=claims => claims.stringify(),
  )
  let available = engine
    .available_claims("demo-user", ["openid", "profile"])
    .unwrap()
  assert_eq(available.get("sub"), Some(Json::string("demo-user")))
  assert_eq(available.get("email"), Some(Json::string("alice@example.test")))
  assert_eq(available.get("name"), None)
  assert_eq(available.get("email_verified"), None)
  let bad_claims =
    #|{"issuer": "https://id.example.com", "claims": {"profile": "name"},
    #| "clients": [], "users": []}
  assert_true(load_config(bad_claims, None) is Err(InvalidConfig(_)))
}

///|
test "clientBasedCORS callback replaces the default origin policy" {
  let client = demo_client()
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    client_based_cors=Some((origin, client) => {
      ignore(client)
      origin == "https://allowed.example"
    }),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(provider.allows_cors_origin("https://allowed.example", client))
  assert_false(provider.allows_cors_origin("http://127.0.0.1:8080", client))
  let default_provider = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(
    default_provider.allows_cors_origin("http://127.0.0.1:8080", client),
  )
  assert_false(default_provider.allows_cors_origin("null", client))
}

///|
test "claims parameter value and values filter the released claims" {
  let parsed = parse_claims_parameter(
    "{\"id_token\":{\"email\":{\"essential\":true,\"value\":\"alice@example.test\"},\"acr\":{\"values\":[\"1\",\"2\"]},\"name\":{\"value\":\"Other\"}}}",
  ).unwrap()
  assert_eq(parsed.id_token.length(), 3)
  let available : Map[String, Json] = {
    "sub": Json::string("demo-user"),
    "email": Json::string("alice@example.test"),
    "acr": Json::string("2"),
    "name": Json::string("Alice"),
  }
  let selected = select_claims(available, parsed.id_token).unwrap()
  assert_eq(selected.get("email"), Some(Json::string("alice@example.test")))
  assert_eq(selected.get("acr"), Some(Json::string("2")))
  assert_eq(selected.get("name"), None)
  let mismatch = parse_claims_parameter(
    "{\"id_token\":{\"email\":{\"essential\":true,\"value\":\"other@example.test\"}}}",
  ).unwrap()
  assert_true(
    select_claims(available, mismatch.id_token)
    is Err({ error: "invalid_request", .. }),
  )
  let wrong_values = parse_claims_parameter(
    "{\"id_token\":{\"acr\":{\"values\":\"not-an-array\"}}}",
  )
  assert_true(wrong_values is Err({ error: "invalid_request", .. }))
}

///|
test "authorization resume route path is exposed" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(provider.path_for("resume", uid=Some("uid-1")), Some("/auth/uid-1"))
  assert_eq(
    provider.url_for("authorization_resume", uid=Some("uid-1")),
    Some("https://id.example.com/auth/uid-1"),
  )
  assert_eq(provider.path_for("resume"), None)
}
