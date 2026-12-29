///|
fn registration_token_hash(token : String) -> String {
  hash_password(token, b"0123456789abcdef", iterations=10_000)
}

///|
test "dynamic registration parses a code client and validates consistency" {
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile",
    "client_name": "Registered app",
  }
  let registration = parse_client_registration(json, "dyn-code", None, None).unwrap()
  assert_eq(registration.client.client_id, "dyn-code")
  assert_eq(registration.client.redirect_uris, [
    "http://127.0.0.1:8090/callback",
  ])
  assert_eq(registration.client.scopes, ["openid", "profile"])
  assert_eq(registration.client.auth_method, client_auth_none)
  guard registration.metadata
    is {
      "grant_types": Array(grants),
      "response_types": Array(responses),
      "client_name": String("Registered app"),
      ..
    } else {
    fail("expected normalized metadata")
  }
  assert_eq(grants.length(), 2)
  assert_eq(responses.length(), 1)
}

///|
test "dynamic registration rejects inconsistent metadata" {
  let missing_redirect : Json = {
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "scope": "openid",
  }
  assert_true(
    parse_client_registration(missing_redirect, "c1", None, None) is Err(_),
  )
  let missing_openid : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "scope": "profile",
  }
  assert_true(
    parse_client_registration(missing_openid, "c2", None, None) is Err(_),
  )
  let response_without_code : Json = {
    "grant_types": ["client_credentials"],
    "response_types": ["code"],
    "scope": "api",
    "token_endpoint_auth_method": "client_secret_basic",
  }
  let secret_hash = hash_password(
    "secret",
    b"0123456789abcdef",
    iterations=10_000,
  )
  assert_true(
    parse_client_registration(
      response_without_code,
      "c3",
      Some(secret_hash),
      None,
    )
    is Err(_),
  )
  let public_client_credentials : Json = {
    "grant_types": ["client_credentials"],
    "response_types": [],
    "scope": "api",
    "token_endpoint_auth_method": "none",
  }
  assert_true(
    parse_client_registration(public_client_credentials, "c4", None, None)
    is Err(_),
  )
  let unsupported_grant : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "grant_types": ["implicit"],
    "scope": "openid",
  }
  assert_true(
    parse_client_registration(unsupported_grant, "c5", None, None) is Err(_),
  )
}

///|
test "dynamic registry supports register use read update and delete" {
  let provider = Provider::new(
    "https://id.example.com",
    [],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile",
  }
  let registration = parse_client_registration(json, "dyn-code", None, None).unwrap()
  let token_hash = registration_token_hash("registration-token")
  provider.register_dynamic_client(registration, token_hash).unwrap()
  assert_eq(provider.client_ids(), ["dyn-code"])
  assert_true(provider.client("dyn-code") is Some(_))
  assert_true(
    provider.verify_registration_token("dyn-code", "registration-token"),
  )
  assert_false(provider.verify_registration_token("dyn-code", "wrong-token"))
  // The dynamic client can drive authorization validation.
  let request : AuthorizationRequest = {
    ..valid_request(),
    client_id: "dyn-code",
    redirect_uri: "http://127.0.0.1:8090/callback",
  }
  assert_true(provider.validate_authorization(request) is Ok(_))
  let updated_json : Json = {
    "redirect_uris": ["http://127.0.0.1:8091/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
  }
  let updated = parse_client_registration(updated_json, "dyn-code", None, None).unwrap()
  provider.update_dynamic_client("dyn-code", updated).unwrap()
  assert_eq(provider.client("dyn-code").unwrap().redirect_uris, [
    "http://127.0.0.1:8091/callback",
  ])
  assert_true(provider.delete_dynamic_client("dyn-code"))
  assert_true(provider.client("dyn-code") is None)
  assert_false(provider.delete_dynamic_client("dyn-code"))
}

///|
test "a dynamically registered client_credentials client can issue tokens" {
  let provider = Provider::new(
    "https://id.example.com",
    [],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let secret_hash = hash_password(
    "service-secret",
    b"0123456789abcdef",
    iterations=10_000,
  )
  let json : Json = {
    "grant_types": ["client_credentials"],
    "response_types": [],
    "token_endpoint_auth_method": "client_secret_basic",
    "scope": "api",
  }
  let registration = parse_client_registration(
    json,
    "dyn-service",
    Some(secret_hash),
    None,
  ).unwrap()
  let engine = AuthorizationServer::new(
    provider,
    accounts=AccountStore::new([]).unwrap(),
    clock=() => 1000L,
    random=() => "dynamic-id",
    sign=claims => claims.stringify(),
  )
  // Registration happens after the engine copied the Provider; the shared
  // registry store must still make the new client visible to the engine.
  provider
  .register_dynamic_client(
    registration,
    registration_token_hash("registration-token"),
  )
  .unwrap()
  let tokens = engine
    .client_credentials(
      "dyn-service",
      Some("api"),
      client_secret=Some("service-secret"),
    )
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  assert_true(
    engine.introspect(access, "dyn-service")
    is { "active": True, "sub": String("dyn-service"), .. },
  )
}

///|
test "refresh_token-only registration is rejected" {
  let refresh_only : Json = {
    "grant_types": ["refresh_token"],
    "scope": "openid",
  }
  assert_true(
    parse_client_registration(refresh_only, "c6", None, None) is Err(_),
  )
}

///|
test "a registered client can ask for an encrypted ID Token" {
  let record = generate_key("reg-enc", 1000L)
  let jwk : Json = { "kid": record.kid, "n": record.n, "e": record.e }
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile",
    "jwks": [jwk],
    "id_token_encrypted_response_alg": "RSA-OAEP-256",
    "id_token_encrypted_response_enc": "A256GCM",
  }
  let registration = parse_client_registration(json, "dyn-enc", None, None).unwrap()
  assert_eq(
    registration.client.id_token_encrypted_response_alg,
    Some("RSA-OAEP-256"),
  )
  assert_eq(
    registration.client.id_token_encrypted_response_enc,
    Some("A256GCM"),
  )
  // The registered metadata echoes the choice back to the client.
  assert_true(
    registration.metadata
    is {
      "id_token_encrypted_response_alg": String("RSA-OAEP-256"),
      "id_token_encrypted_response_enc": String("A256GCM"),
      ..
    },
  )
  // The choice must also survive the store round trip: `/token` looks the client up by id,
  // and a client that lost these fields would silently get a plain (unencrypted) ID Token.
  let provider = Provider::new(
    "https://id.example.com",
    [],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  provider
  .register_dynamic_client(registration, registration_token_hash("token"))
  .unwrap()
  let stored = provider.client("dyn-enc").unwrap()
  assert_eq(stored.id_token_encrypted_response_alg, Some("RSA-OAEP-256"))
  assert_eq(stored.id_token_encrypted_response_enc, Some("A256GCM"))
  // A weak algorithm, or an algorithm with no key to seal to, is refused.
  let weak : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "jwks": [jwk],
    "id_token_encrypted_response_alg": "RSA1_5",
  }
  let keyless : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "id_token_encrypted_response_alg": "RSA-OAEP-256",
  }
  for bad in [weak, keyless] {
    assert_true(parse_client_registration(bad, "dyn-bad", None, None) is Err(_))
  }
}
