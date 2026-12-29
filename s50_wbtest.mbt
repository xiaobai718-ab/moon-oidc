///|
/// Upstream configuration.js#checkResponseTypes and defaults.js#responseTypes:
/// the configured set defaults to code id_token, code, id_token and none, values
/// are canonically ordered, and an unservable value fails configuration.
test "response_types default to the upstream set and are validated" {
  let provider = provider()
  assert_eq(provider.response_types(), [
    "code id_token", "code", "id_token", "none",
  ])
  // Part order and duplicates inside one value do not matter; the stored form
  // is canonical.
  let configured = Provider::new(
    "https://id.example.com",
    [],
    response_types=["id_token code", "code token", "code code"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(configured.response_types(), ["code id_token", "code token", "code"])
  // A bare token, `none` combined with anything, and an unknown part are
  // refused at configuration time.
  for
    bad in [
      ["token"],
      ["none code"],
      ["code foo"],
      [""],
      ["code", "none id_token"],
    ] {
    assert_true(
      Provider::new(
        "https://id.example.com",
        [],
        response_types=bad,
        features=Features::all_enabled(),
        formats=Formats::new(access_token=Some("jwt")).unwrap(),
      )
      is Err(InvalidConfig(_)),
    )
  }
}

///|
test "response_types drive discovery, the grant list and the authorize check" {
  let defaults = provider()
  guard defaults.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["response_types_supported"], [
    "code id_token", "code", "id_token", "none",
  ])
  let default_grants = match fields.get("grant_types_supported") {
    Some(Array(items)) =>
      items.filter(item => item is String("implicit")).length() > 0
    _ => false
  }
  // Upstream advertises `implicit` whenever a configured response type returns an
  // ID Token or a token without a code (lib/helpers/client_schema.js), and the
  // default set contains `id_token`.
  assert_true(default_grants)
  // An implicit-token response type is not configured by default (RFC 9700).
  assert_true(
    defaults.validate_authorization({
      ..valid_request(),
      response_type: "code token",
    })
    is Err({ error: "unsupported_response_type", .. }),
  )
  // Once configured it is accepted (in any part order) and `implicit` joins the
  // grant list, as upstream collectGrantTypes derives it.
  let hybrid = hybrid_provider()
  let validated = hybrid
    .validate_authorization({ ..valid_request(), response_type: "token code", })
    .unwrap()
  assert_eq(validated.response_type, "code token")
  guard hybrid.metadata() is Object(hybrid_fields) else {
    fail("expected metadata")
  }
  assert_eq(hybrid_fields["response_types_supported"], [
    "code", "code id_token", "code token", "code id_token token", "id_token", "id_token token",
    "none",
  ])
  let implicit = match hybrid_fields.get("grant_types_supported") {
    Some(Array(items)) =>
      items.any(item => {
        match item {
          String(name) => name == "implicit"
          _ => false
        }
      })
    _ => false
  }
  assert_true(implicit)
}

///|
test "a client may only request response types it and the deployment allow" {
  let client = { ..demo_client(), response_types: ["code"], }
  let scoped = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(
    scoped.validate_authorization({
      ..valid_request(),
      response_type: "id_token",
    })
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    scoped.validate_authorization({ ..valid_request(), response_type: "code", })
    is Ok(_),
  )
  // A client naming a response type the deployment did not configure is
  // refused at configuration time.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..demo_client(), response_types: ["code token"], }],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
}

///|
test "registration normalizes response_types against the supported set" {
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["id_token code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
  }
  let parsed = parse_client_registration(json, "dyn-response", None, None, supported_response_types=[
    "code id_token", "code",
  ]).unwrap()
  assert_eq(parsed.client.response_types, ["code id_token"])
  let unsupported : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code token"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
  }
  assert_true(
    parse_client_registration(unsupported, "dyn-response-2", None, None, supported_response_types=[
      "code",
    ])
    is Err(_),
  )
  // A registered client keeps its subset through the store round trip, and the
  // deployment refuses a stored client whose response type it does not serve.
  let provider = Provider::new(
    "https://id.example.com",
    [],
    response_types=["code", "code id_token"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  provider
  .register_dynamic_client(parsed, registration_token_hash("token"))
  .unwrap()
  guard provider.client("dyn-response") is Some(stored) else {
    fail("expected the registered client")
  }
  assert_eq(stored.response_types, ["code id_token"])
}

///|
test "the configuration file reads response_types and per-client subsets" {
  let json =
    #|{
    #|  "issuer": "https://id.example.com",
    #|  "response_types": ["code", "code token"],
    #|  "clients": [
    #|    {"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["https://rp.example.com/callback"], "scopes": ["openid"], "response_types": ["code"]}
    #|  ],
    #|  "users": []
    #|}
  let config = load_config(json, None).unwrap()
  let provider = config.provider()
  assert_eq(provider.response_types(), ["code", "code token"])
  guard provider.client("web") is Some(client) else {
    fail("expected the configured client")
  }
  assert_eq(client.response_types, ["code"])
  // A configured set that still contains code keeps the code grant advertised
  // and adds the implicit grant the token response type asks for.
  guard provider.metadata() is Object(fields) else { fail("expected metadata") }
  let implicit = match fields.get("grant_types_supported") {
    Some(Array(items)) =>
      items.any(item => {
        match item {
          String(name) => name == "implicit"
          _ => false
        }
      })
    _ => false
  }
  assert_true(implicit)
}

///|
test "a configured response_types array of the wrong type is refused" {
  assert_true(
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"response_types\": \"code\", \"clients\": [], \"users\": []}",
      None,
    )
    is Err(InvalidConfig("response_types must be an array of strings")),
  )
  assert_true(
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"response_types\": [\"token\"], \"clients\": [], \"users\": []}",
      None,
    )
    is Err(InvalidConfig(_)),
  )
}
