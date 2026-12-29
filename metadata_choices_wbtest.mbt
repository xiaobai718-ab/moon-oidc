///|
test "RP metadata choices select supported preferences before defaults and strip offered lists" {
  let provider = Provider::new(
    "https://id.example.com",
    [],
    features=Features::all_enabled(),
  ).unwrap()
  let input : Json = {
    "id_token_signing_alg_values_supported": ["unsupported", "ES256", "RS256"],
    "id_token_signed_response_alg": "RS256",
    "token_endpoint_auth_methods_supported": ["unsupported", "none"],
  }
  let selected = provider.resolve_client_metadata_choices(input).unwrap()
  guard selected is Object(fields) else { fail("client metadata") }
  assert_eq(fields["id_token_signed_response_alg"], "RS256")
  assert_eq(fields["token_endpoint_auth_method"], "none")
  assert_true(!fields.contains("id_token_signing_alg_values_supported"))
  assert_true(!fields.contains("token_endpoint_auth_methods_supported"))
  // Inputs may be reused by an application without being mutated.
  assert_true(
    input is { "id_token_signing_alg_values_supported": Array(_), .. },
  )
  let selected = provider
    .resolve_client_metadata_choices({
      "id_token_signing_alg_values_supported": ["unsupported", "ES256", "RS256"],
    })
    .unwrap()
  assert_true(
    selected is { "id_token_signed_response_alg": String("ES256"), .. },
  )
  for
    offered in [
      Json::string("ES256"),
      Json::array([]),
      Json::array([Json::string("")]),
      Json::array([Json::number(1)]),
      Json::array([Json::string("unsupported")]),
    ] {
    assert_true(
      provider.resolve_client_metadata_choices({
        "id_token_signing_alg_values_supported": offered,
      })
      is Err(_),
    )
  }
  assert_true(
    provider.resolve_client_metadata_choices({
      "id_token_signed_response_alg": "RS256",
      "id_token_signing_alg_values_supported": ["ES256"],
    })
    is Err(_),
  )
}

///|
test "RP metadata choices respect feature gates and CIMD prefers private_key_jwt independently" {
  let provider = Provider::new("https://id.example.com", []).unwrap()
  let input : Json = { "id_token_signing_alg_values_supported": ["ES256"] }
  assert_eq(provider.resolve_client_metadata_choices(input).unwrap(), input)
  let selected = provider
    .resolve_client_metadata_choices(
      {
        "token_endpoint_auth_method": "none",
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
      },
      cimd=true,
    )
    .unwrap()
  assert_true(
    selected is { "token_endpoint_auth_method": String("private_key_jwt"), .. },
  )
  assert_true(
    provider
    .resolve_client_metadata_choices(Json::object(Map([])), cimd=true)
    .unwrap()
    is { "token_endpoint_auth_method": String("none"), .. },
  )
}

///|
test "configured RP metadata choices affect the actual issuer signing selection" {
  let config : Json = {
    "issuer": "https://id.example.com",
    "users": [],
    "features": { "rpMetadataChoices": true },
    "clients": [
      {
        "client_id": "choice-rp",
        "redirect_uris": ["https://rp.example/cb"],
        "scopes": ["openid"],
        "id_token_signing_alg_values_supported": [
          "unsupported", "ES256", "RS256",
        ],
        "token_endpoint_auth_methods_supported": ["unsupported", "none"],
      },
    ],
  }
  let client = load_config(config.stringify(), None)
    .unwrap()
    .provider()
    .client("choice-rp")
    .unwrap()
  assert_eq(client.jose.id_token_alg(), "ES256")
  assert_eq(client.auth_method, "none")
}

///|
test "registered client and rotated management credential restore together without partial writes" {
  let engine = test_engine(Ref(1000L))
  let metadata : Json = {
    "redirect_uris": ["https://rp.example/cb"],
    "scope": "openid profile",
    "token_endpoint_auth_method": "none",
    "id_token_signed_response_alg": "ES256",
  }
  let parsed = parse_client_registration(metadata, "durable-client", None, None).unwrap()
  engine.provider
  .register_dynamic_client(parsed, registration_token_hash("old-token"))
  .unwrap()
  assert_true(
    engine.provider.rotate_registration_access_token(
      "durable-client",
      registration_token_hash("new-token"),
    ),
  )
  let snapshot = engine.snapshot()
  let restored = test_engine(Ref(1000L))
  restored.restore(snapshot).unwrap()
  assert_eq(
    restored.provider.client("durable-client").unwrap().jose.id_token_alg(),
    "ES256",
  )
  assert_true(
    restored.provider.verify_registration_token("durable-client", "new-token"),
  )
  assert_true(
    !restored.provider.verify_registration_token("durable-client", "old-token"),
  )
  guard snapshot is Object(fields) else { fail("snapshot") }
  fields["consents"] = ["malformed"]
  let target = test_engine(Ref(1000L))
  assert_true(target.restore(Json::object(fields)) is Err(_))
  assert_true(target.provider.client("durable-client") is None)
  assert_true(
    !target.provider.verify_registration_token("durable-client", "new-token"),
  )
}
