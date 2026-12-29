///|
test "client secret is shared JOSE material independent of the authentication auth_method" {
  for
    auth_method in [
      "none", "private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth",
    ] {
    assert_true(
      !client_metadata_needs_secret(Json::object(Map([])), auth_method),
    )
    assert_true(
      client_metadata_needs_secret(
        { "id_token_signed_response_alg": "HS256" },
        auth_method,
      ),
    )
    assert_true(
      client_metadata_needs_secret(
        { "id_token_encrypted_response_alg": "dir" },
        auth_method,
      ),
    )
    assert_true(
      client_metadata_needs_secret(
        { "request_object_encryption_alg": "A128KW" },
        auth_method,
      ),
    )
  }
  for
    auth_method in [
      "client_secret_basic", "client_secret_post", "client_secret_jwt",
    ] {
    assert_true(
      client_metadata_needs_secret(Json::object(Map([])), auth_method),
    )
  }
}

///|
test "standard client_secret config serves Basic authentication and symmetric JOSE without changing methods" {
  let config : Json = {
    "issuer": "https://id.example.com",
    "users": [],
    "clients": [
      {
        "client_id": "secret-client",
        "redirect_uris": ["https://rp.example/cb"],
        "scopes": ["openid"],
        "token_endpoint_auth_method": "client_secret_basic",
        "client_secret": "shared-client-secret",
      },
    ],
  }
  let provider = load_config(config.stringify(), None).unwrap().provider()
  let client = provider.client("secret-client").unwrap()
  assert_eq(client.jwt_secret, Some("shared-client-secret"))
  assert_true(
    provider.authenticate_client(
      "secret-client",
      secret=Some("shared-client-secret"),
    )
    is Ok(_),
  )
  assert_true(
    provider.authenticate_client(
      "secret-client",
      secret=Some("incorrect-secret"),
    )
    is Err(_),
  )
  assert_true(client.encryption_key("dir", "A256GCM") is Ok(_))
  let restored = client_restore(client_entry(client)).unwrap()
  assert_eq(restored.jwt_secret, client.jwt_secret)
  assert_eq(restored.secret_hash, client.secret_hash)
}
