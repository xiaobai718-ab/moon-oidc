///|
/// S62: grant-level entities, registration access token rotation, client
/// defaults and the openid4vci feature switch.

///|
test "grant entities can be listed and revoked by grant id" {
  let now = Ref(1000L)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s62-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let id = engine.begin(refresh_request(), "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens
    is {
      "access_token": String(access_token),
      "refresh_token": String(refresh_token),
      ..
    } else {
    fail("expected tokens")
  }
  let refresh = engine.find_refresh_token(refresh_token).unwrap()
  let grants = engine.list_grants()
  assert_eq(grants.length(), 1)
  assert_eq(grants[0].id, refresh.family)
  assert_true(engine.revoke_grant(refresh.family))
  assert_false(engine.revoke_grant(refresh.family))
  assert_true(engine.find_grant(refresh.family) is None)
  assert_true(engine.find_access_token(access_token) is None)
  assert_true(engine.find_refresh_token(refresh_token) is None)
}

///|
test "revoking a client's grants removes only that client's tokens" {
  let now = Ref(1000L)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client(), { ..demo_client(), client_id: "other-web", }],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s62-revoke-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let first_id = engine.begin(valid_request(), "browser").unwrap()
  let first_response = engine
    .login(first_id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let first_code = first_response.parameter("code").unwrap()
  let first_tokens = engine
    .exchange(first_code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard first_tokens is { "access_token": String(first_access), .. } else {
    fail("expected first token")
  }
  let second_id = engine
    .begin({ ..valid_request(), client_id: "other-web", }, "browser")
    .unwrap()
  let second_response = engine
    .login(second_id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let second_code = second_response.parameter("code").unwrap()
  let second_tokens = engine
    .exchange(second_code, "other-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard second_tokens is { "access_token": String(second_access), .. } else {
    fail("expected second token")
  }
  assert_true(engine.revoke_client_grants("other-web", "demo-user"))
  assert_true(engine.find_access_token(second_access) is None)
  assert_true(engine.find_access_token(first_access) is Some(_))
  assert_false(engine.revoke_client_grants("other-web", "nobody"))
}

///|
test "registration access token rotation replaces the stored hash" {
  let provider = Provider::new(
    "https://id.example.com",
    [],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let client = { ..demo_client(), client_id: "dynamic-app", }
  let registration : ClientRegistration = {
    client,
    metadata: { "client_id": Json::string("dynamic-app") },
  }
  let old_hash = hash_password(
    "old-token",
    b"0123456789abcdef",
    iterations=10_000,
  )
  provider.register_dynamic_client(registration, old_hash).unwrap()
  assert_true(provider.verify_registration_token("dynamic-app", "old-token"))
  assert_false(provider.verify_registration_token("dynamic-app", "new-token"))
  let new_hash = hash_password(
    "new-token",
    b"0123456789abcdef",
    iterations=10_000,
  )
  assert_true(
    provider.rotate_registration_access_token("dynamic-app", new_hash),
  )
  assert_false(provider.verify_registration_token("dynamic-app", "old-token"))
  assert_true(provider.verify_registration_token("dynamic-app", "new-token"))
  assert_false(provider.rotate_registration_access_token("missing", new_hash))
}

///|
test "clientDefaults apply to configured and dynamically registered clients" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "clientDefaults": {
    #|   "token_endpoint_auth_method": "client_secret_basic",
    #|   "response_types": ["code"],
    #|   "grant_types": ["authorization_code"]
    #| },
    #| "clients": [
    #|   {"client_id": "web", "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|    "scopes": ["openid"],
    #|    "client_secret_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA"}
    #| ],
    #| "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_eq(
    provider.client_defaults().token_endpoint_auth_method,
    "client_secret_basic",
  )
  assert_eq(provider.client_defaults().response_types, ["code"])
  let client = provider.client("web").unwrap()
  assert_eq(client.auth_method, client_auth_basic)
  assert_eq(client.response_types, ["code"])
  let registration_json : Json = {
    "client_id": "dyn",
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "scope": "openid",
    "client_secret_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA",
  }
  let parsed = parse_client_registration(
    registration_json,
    "dyn",
    Some("pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA"),
    None,
    default_auth_method=client_auth_basic,
    default_response_types=["code"],
    default_grant_types=["authorization_code"],
  ).unwrap()
  assert_eq(parsed.client.auth_method, client_auth_basic)
  assert_eq(parsed.client.response_types, ["code"])
  // Upstream validates the default against clientAuthMethods through the client
  // schema, not at configuration time: a deployment with no clients loads, and a
  // client that inherits a disallowed method is refused.
  let no_clients =
    #|{"issuer": "https://id.example.com",
    #| "clientDefaults": {"token_endpoint_auth_method": "client_secret_post"},
    #| "clientAuthMethods": ["none"],
    #| "clients": [], "users": []}
  assert_true(load_config(no_clients, None) is Ok(_))
  let bad_defaults =
    #|{"issuer": "https://id.example.com",
    #| "clientDefaults": {"token_endpoint_auth_method": "client_secret_post"},
    #| "clientAuthMethods": ["none"],
    #| "clients": [{"client_id": "web", "redirect_uris": ["http://127.0.0.1:8080/callback"], "scopes": ["openid"]}],
    #| "users": []}
  assert_true(load_config(bad_defaults, None) is Err(InvalidClient("web")))
}

///|
test "openid4vci feature gates discovery and pre-authorized grant" {
  let off_features = Features::new(
    base=Features::all_enabled(),
    openid4vci=Some(false),
  ).unwrap()
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=off_features,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_false(provider.features().openid4vci())
  guard provider.metadata() is Object(fields) else { fail("metadata") }
  guard fields.get("grant_types_supported") is Some(Array(grants)) else {
    fail("grant_types_supported")
  }
  assert_false(
    grants.any(item => {
      item is String(value) && value == grant_type_pre_authorized_code
    }),
  )
  let json =
    #|{"issuer": "https://id.example.com",
    #| "features": {"openid4vci": false},
    #| "clients": [], "users": []}
  let configured = load_config(json, None).unwrap().provider()
  assert_false(configured.features().openid4vci())
}
