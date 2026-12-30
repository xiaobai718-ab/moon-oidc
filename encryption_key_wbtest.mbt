///|
test "client encryption supports AES wrapping and direct keys with every content encryption family" {
  let secret = "client-encryption-secret"
  let client = {
    ..demo_client(),
    jwt_secret: Some(secret),
    auth_method: client_auth_secret_jwt,
  }
  let engine = AuthorizationServer::new(
    Provider::new("https://id.example.com", [client]).unwrap(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "unused",
    sign=claims => claims.stringify(),
  )
  for
    alg in [
      "A128KW", "A192KW", "A256KW", "A128GCMKW", "A192GCMKW", "A256GCMKW", "dir",
    ] {
    for
      enc in [
        "A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512",
      ] {
      let token = engine
        .encrypt_for_client(client, "nested-jwt", alg, enc, { "cty": "JWT" })
        .unwrap()
      let (key, _) = client.encryption_key(alg, enc).unwrap()
      guard key is @jwe.Shared(secret) else { fail("shared key") }
      let plain = @jwe.decrypt(
        token,
        key=@jwe.Shared(secret),
        alg=@jwe.Alg::of(alg),
        enc=@jwe.Enc::of(enc),
      )
      assert_eq(@utf8.decode(plain), "nested-jwt")
    }
  }
}

///|
test "EC client encryption selects an enc key and generates a fresh ephemeral key for each token" {
  let private = generate_signing_jwk("ES256", "ec-encryption").unwrap()
  guard private is Object(fields) && fields.get("d") is Some(String(scalar)) else {
    fail("EC key")
  }
  fields["use"] = Json::string("enc")
  let public = JoseKey::new(Json::object(fields)).unwrap().public_json()
  let client = {
    ..demo_client(),
    jose: ClientJose::new(keys=[public]).unwrap(),
  }
  let engine = AuthorizationServer::new(
    Provider::new("https://id.example.com", [client]).unwrap(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "unused",
    sign=claims => claims.stringify(),
  )
  for alg in ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"] {
    for
      enc in [
        "A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512",
      ] {
      let token = engine
        .encrypt_for_client(client, "nested-jwt", alg, enc, { "cty": "JWT" })
        .unwrap()
      let second = engine
        .encrypt_for_client(client, "nested-jwt", alg, enc, { "cty": "JWT" })
        .unwrap()
      assert_true(token != second)
      let plain = @jwe.decrypt(
        token,
        key=@jwe.Agreement(@curve.P256, decode_b64url(scalar)),
        alg=@jwe.Alg::of(alg),
        enc=@jwe.Enc::of(enc),
      )
      assert_eq(@utf8.decode(plain), "nested-jwt")
    }
  }
}

///|
test "short EC JWK coordinates are padded to the RFC 7518 fixed length" {
  // P-256 public key whose x coordinate lost its leading zero octet.
  let short : Json = {
    "kty": Json::string("EC"),
    "crv": Json::string("P-256"),
    "x": Json::string("-0oitW1p2iEmBbetocml8vnhK7AdICk665p9shJZNA"),
    "y": Json::string("WYg-MGGXvQps0ewEUgkkar6Nf8c84unf7d2L7lVot4M"),
    "kid": Json::string("short-ec"),
    "use": Json::string("enc"),
  }
  let normalized = normalized_public_jwk(short).unwrap()
  guard normalized is Object(fields) else { fail("expected object") }
  let x = match fields.get("x") {
    Some(String(value)) => value
    _ => fail("missing x")
  }
  let y = match fields.get("y") {
    Some(String(value)) => value
    _ => fail("missing y")
  }
  assert_eq(decode_b64url(x).length(), 32)
  assert_eq(decode_b64url(y).length(), 32)
  let keys = match fields.get("kty") {
    Some(String("EC")) => [normalized]
    _ => fail("expected EC")
  }
  let client = {
    ..demo_client(),
    jose: ClientJose::new(keys~).unwrap(),
    id_token_encrypted_response_alg: Some("ECDH-ES"),
    id_token_encrypted_response_enc: Some("A128GCM"),
  }
  assert_true(client.encryption_key("ECDH-ES", "A128GCM") is Ok(_))
  // Configuration validation also accepts a client with such a key.
  let provider = Provider::new("https://id.example.com", [client]).unwrap()
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "unused",
    sign=claims => claims.stringify(),
  )
  assert_true(
    engine.encrypt_for_client(client, "nested-jwt", "ECDH-ES", "A128GCM", {})
    is Ok(_),
  )
}
