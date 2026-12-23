///|
/// S59: extension points (`registerGrantType`, `registerResponseMode`) and
/// read-only entity views over persisted protocol state.

///|
test "custom grant types are advertised and dispatch through their handler" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let handler : CustomGrantHandler = (engine, client, fields) => {
    let value = fields.get("value").unwrap_or("")
    ignore(engine)
    Ok({
      "grant_type": "urn:example:custom",
      "client_id": client.client_id,
      "value": value,
    })
  }
  let _ = provider.register_grant_type("urn:example:custom", handler, parameters=[
    "value",
  ])
  assert_eq(provider.custom_grant_types(), ["urn:example:custom"])
  guard provider.custom_grant("urn:example:custom") is Some(registration) else {
    fail("expected the registered grant")
  }
  assert_eq(registration.parameters, ["value"])
  guard provider.metadata() is Object(fields) else {
    fail("expected metadata object")
  }
  guard fields.get("grant_types_supported") is Some(Array(grant_types)) else {
    fail("expected grant_types_supported")
  }
  assert_true(
    grant_types.any(item => {
      item is String(value) && value == "urn:example:custom"
    }),
  )
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "s59-id",
    sign=claims => claims.stringify(),
  )
  let result = (registration.handler)(engine, demo_client(), { "value": "ok" })
  guard result is Ok(document) else {
    fail("expected the custom grant handler to succeed")
  }
  guard document
    is { "client_id": String(client_id), "value": String(value), .. } else {
    fail("unexpected custom grant response")
  }
  assert_eq(client_id, "demo-web")
  assert_eq(value, "ok")
}

///|
test "custom response modes validate and reach the authorization response" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let _ = provider.register_response_mode("custom_redirect", (
    redirect_uri,
    parameters,
  ) => Redirect(redirect_uri + "?" + parameters.length().to_string()))
  assert_eq(provider.custom_response_modes(), ["custom_redirect"])
  guard provider.metadata() is Object(fields) else {
    fail("expected metadata object")
  }
  guard fields.get("response_modes_supported") is Some(Array(modes)) else {
    fail("expected response_modes_supported")
  }
  assert_true(
    modes.any(item => item is String(value) && value == "custom_redirect"),
  )
  let validated = provider
    .validate_authorization({
      ..valid_request(),
      response_mode: Some("custom_redirect"),
    })
    .unwrap()
  assert_eq(validated.response_mode, "custom_redirect")
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s59-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let id = engine
    .begin(
      { ..valid_request(), response_mode: Some("custom_redirect"), },
      "browser",
    )
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(response.mode, "custom_redirect")
}

///|
test "entity views find issued codes tokens refresh tokens and grants" {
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
      "s59-entity-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let id = engine.begin(refresh_request(), "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let code_entity = engine.find_authorization_code(code).unwrap()
  assert_eq(code_entity.client_id, "demo-web")
  assert_eq(code_entity.subject, "demo-user")
  assert_eq(code_entity.redirect_uri, "http://127.0.0.1:8080/callback")
  assert_true(code_entity.expires > now.val)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens
    is {
      "access_token": String(access_token),
      "refresh_token": String(refresh_token),
      ..
    } else {
    fail("expected access and refresh tokens")
  }
  let access_entity = engine.find_access_token(access_token).unwrap()
  assert_eq(access_entity.client_id, "demo-web")
  assert_eq(access_entity.subject, "demo-user")
  assert_eq(access_entity.scopes, ["openid", "profile", "offline_access"])
  let refresh_entity = engine.find_refresh_token(refresh_token).unwrap()
  assert_eq(refresh_entity.client_id, "demo-web")
  assert_eq(refresh_entity.subject, "demo-user")
  assert_false(refresh_entity.used)
  let grant_entity = engine.find_grant(refresh_entity.family).unwrap()
  assert_eq(grant_entity.id, refresh_entity.family)
  assert_eq(grant_entity.client_id, "demo-web")
  assert_eq(grant_entity.subject, "demo-user")
  assert_eq(grant_entity.scopes, ["openid", "profile", "offline_access"])
  assert_true(engine.find_access_token("missing") is None)
  assert_true(engine.find_authorization_code("missing") is None)
  assert_true(engine.find_refresh_token("missing") is None)
  assert_true(engine.find_grant("missing") is None)
  assert_true(
    provider.find_client("demo-web") is Some({ client_id: "demo-web", .. }),
  )
  assert_true(provider.find_client("missing") is None)
}
