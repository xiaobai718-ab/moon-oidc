///|
/// S63: full client metadata choices (JARM/JAR algorithms, acr defaults) and
/// fetch response body limits.

///|
test "client metadata choices are parsed validated and stored" {
  let (key, jwk) = test_rsa()
  let client = {
    ..private_key_jwt_client(jwk),
    authorization_signed_response_alg: Some("RS256"),
    authorization_encrypted_response_alg: Some("RSA-OAEP-256"),
    authorization_encrypted_response_enc: Some("A256GCM"),
    request_object_signing_alg: Some("RS256"),
    default_acr_values: ["urn:example:acr"],
    require_auth_time: true,
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    acr_values=["urn:example:acr"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let loaded = provider.client("key-jwt-app").unwrap()
  assert_eq(loaded.authorization_signed_response_alg, Some("RS256"))
  assert_eq(loaded.authorization_encrypted_response_alg, Some("RSA-OAEP-256"))
  assert_eq(loaded.request_object_signing_alg, Some("RS256"))
  assert_eq(loaded.default_acr_values, ["urn:example:acr"])
  assert_true(loaded.require_auth_time)
  // Unsupported signing choice is refused at configuration time.
  let bad_alg = { ..client, request_object_signing_alg: Some("ES256"), }
  assert_true(
    Provider::new(
      "https://id.example.com",
      [bad_alg],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("key-jwt-app")),
  )
  // default_acr_values must be among the configured acrValues.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [client],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("key-jwt-app")),
  )
  // The registration parser reads and echoes the same metadata.
  let registration_json : Json = {
    "redirect_uris": ["http://127.0.0.1:8084/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "scope": "openid",
    "token_endpoint_auth_method": "private_key_jwt",
    "jwks": [{ "kty": "RSA", "kid": jwk.kid, "n": jwk.n, "e": jwk.e }],
    "authorization_signed_response_alg": "RS256",
    "authorization_encrypted_response_alg": "RSA-OAEP-256",
    "authorization_encrypted_response_enc": "A256GCM",
    "request_object_signing_alg": "RS256",
    "default_acr_values": ["urn:example:acr"],
    "require_auth_time": true,
  }
  let parsed = parse_client_registration(
    registration_json,
    "key-jwt-app",
    None,
    None,
    source=ClientMetadataSource::Registration,
  ).unwrap()
  assert_eq(parsed.client.authorization_signed_response_alg, Some("RS256"))
  assert_eq(
    parsed.client.authorization_encrypted_response_alg,
    Some("RSA-OAEP-256"),
  )
  assert_eq(parsed.client.request_object_signing_alg, Some("RS256"))
  assert_eq(parsed.client.default_acr_values, ["urn:example:acr"])
  assert_true(parsed.client.require_auth_time)
  guard parsed.metadata
    is {
      "authorization_signed_response_alg": String("RS256"),
      "request_object_signing_alg": String("RS256"),
      ..
    } else {
    fail("registration response lost metadata")
  }
  // Stored dynamic clients keep the new fields.
  let store_provider = Provider::new(
    "https://id.example.com",
    [],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let registration : ClientRegistration = {
    client: parsed.client,
    metadata: parsed.metadata,
  }
  store_provider
  .register_dynamic_client(
    registration,
    hash_password("token", b"0123456789abcdef", iterations=10_000),
  )
  .unwrap()
  let stored = store_provider.client("key-jwt-app").unwrap()
  assert_eq(stored.request_object_signing_alg, Some("RS256"))
  assert_eq(stored.default_acr_values, ["urn:example:acr"])
  ignore(key)
  let bad_request_object = {
    ..private_key_jwt_client(jwk),
    request_object_signing_alg: Some("HS256"),
  }
  let (request_key, request_jwk) = test_rsa()
  let request_client = {
    ..private_key_jwt_client(request_jwk),
    request_object_signing_alg: Some("HS256"),
  }
  let issuer = "https://id.example.com"
  let claims = jar_claims(
    request_client.client_id,
    issuer,
    "http://127.0.0.1:8084/callback",
    1000L,
    1300L,
    None,
    "openid",
  )
  let signed = rs256_assertion(claims, request_key, request_jwk.kid)
  assert_true(
    authorization_request_from_request_object(
      request_client, signed, issuer, 1000L,
    )
    is Err({ error: "invalid_request", .. }),
  )
  ignore(bad_request_object)
}

///|
test "JARM encrypted response metadata seals the authorization response" {
  let (_, jwk) = test_rsa()
  let client = {
    ..demo_client(),
    jwks: [jwk],
    authorization_signed_response_alg: Some("RS256"),
    authorization_encrypted_response_alg: Some("RSA-OAEP-256"),
    authorization_encrypted_response_enc: Some("A256GCM"),
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s63-id-" + count.val.to_string()
    },
    sign=claims => "signed." + claims.stringify() + ".jwt",
  )
  engine.set_response_signer(claims => "signed." + claims.stringify() + ".jwt")
  let id = engine
    .begin({ ..valid_request(), response_mode: Some("query.jwt"), }, "browser")
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let token = response.parameter("response").unwrap()
  // A JWE compact serialization has five segments, unlike the three-segment JWS.
  assert_eq(token.split(".").collect().length(), 5)
  assert_eq(response.mode, response_mode_query)
}

///|
test "fetchResponseBodyLimits configures external fetch limits" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "fetchResponseBodyLimits": {
    #|   "client_id metadata document": 4096,
    #|   "jwks_uri": null
    #| },
    #| "clients": [], "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_eq(
    provider.fetch_response_body_limit("client_id metadata document"),
    4096,
  )
  assert_eq(provider.fetch_response_body_limit("jwks_uri"), -1)
  let defaults = load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [], \"users\": []}",
      None,
    )
    .unwrap()
    .provider()
  assert_eq(
    defaults.fetch_response_body_limit("client_id metadata document"),
    5120,
  )
  assert_eq(defaults.fetch_response_body_limit("jwks_uri"), -1)
  let bad =
    #|{"issuer": "https://id.example.com",
    #| "fetchResponseBodyLimits": {"jwks_uri": 0},
    #| "clients": [], "users": []}
  assert_true(load_config(bad, None) is Err(InvalidConfig(_)))
}
