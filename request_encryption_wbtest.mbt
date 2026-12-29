///|
test "symmetric encrypted requests use the named client's secret and respect feature and algorithm gates" {
  let client = {
    ..demo_client(),
    auth_method: client_auth_secret_jwt,
    jwt_secret: Some("request-client-secret"),
  }
  let other = {
    ..client,
    client_id: "other-client",
    jwt_secret: Some("a-different-secret"),
  }
  let enabled = EnabledJwa::new(
    request_object_encryption_alg=Some(supported_jwe_key_algorithms()),
    request_object_encryption_enc=Some(jwa_supported_encryption_enc()),
  ).unwrap()
  let provider = Provider::new(
    "https://id.example.com",
    [client, other],
    features=Features::all_enabled(),
    enabled_jwa=enabled,
  ).unwrap()
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "unused",
    sign=claims => claims.stringify(),
  )
  for
    alg in [
      "dir", "A128KW", "A192KW", "A256KW", "A128GCMKW", "A192GCMKW", "A256GCMKW",
    ] {
    for enc in jwa_supported_encryption_enc() {
      let encrypted = engine
        .encrypt_for_client(client, "signed.request.jwt", alg, enc, Map([]))
        .unwrap()
      assert_eq(
        engine
        .open_request_object(encrypted, client_id=Some("demo-web"))
        .unwrap(),
        "signed.request.jwt",
      )
      assert_true(engine.open_request_object(encrypted) is Err(_))
      assert_true(
        engine.open_request_object(encrypted, client_id=Some("other-client"))
        is Err(_),
      )
      let disabled = {
        ..engine,
        provider: {
          ..provider,
          features: Features::new(
            encryption=Some(false),
            base=Features::all_enabled(),
          ).unwrap(),
        },
      }
      assert_true(
        disabled.open_request_object(encrypted, client_id=Some("demo-web"))
        is Err(_),
      )
      let restricted = {
        ..engine,
        provider: {
          ..provider,
          enabled_jwa: EnabledJwa::new(request_object_encryption_alg=Some([])).unwrap(),
        },
      }
      assert_true(
        restricted.open_request_object(encrypted, client_id=Some("demo-web"))
        is Err(_),
      )
    }
  }
}

///|
test "private EC request keys select the matching curve kid and deriveBits permission" {
  for signing in ["ES256", "ES384", "ES512"] {
    guard generate_signing_jwk(signing, "request-key").unwrap()
      is Object(fields) else {
      fail("key")
    }
    fields["use"] = "enc"
    let private = Json::object(fields)
    let public = JoseKey::new(private).unwrap().public_json()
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
    let encrypted = engine
      .encrypt_for_client(
        client,
        "signed.request.jwt",
        "ECDH-ES",
        "A256GCM",
        Map([]),
      )
      .unwrap()
    assert_eq(
      open_request_object(encrypted, keys=[private]).unwrap(),
      "signed.request.jwt",
    )
    fields["key_ops"] = ["deriveBits"]
    assert_true(
      open_request_object(encrypted, keys=[Json::object(fields)]) is Ok(_),
    )
    for
      ops in [
        Json::array([]),
        Json::array([Json::string("encrypt")]),
        Json::array([Json::string("unwrapKey")]),
      ] {
      fields["key_ops"] = ops
      assert_true(
        open_request_object(encrypted, keys=[Json::object(fields)]) is Err(_),
      )
    }
    fields.remove("key_ops")
    fields["kid"] = "wrong-key-id"
    assert_true(
      open_request_object(encrypted, keys=[Json::object(fields)]) is Err(_),
    )
  }
}

///|
test "compressed and unrecognized critical encrypted requests are refused" {
  let client = {
    ..demo_client(),
    auth_method: client_auth_secret_jwt,
    jwt_secret: Some("secret"),
  }
  let engine = AuthorizationServer::new(
    Provider::new("https://id.example.com", [client]).unwrap(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "unused",
    sign=claims => claims.stringify(),
  )
  for
    headers in [
      {
        "crit": Json::array([Json::string("custom")]),
        "custom": Json::boolean(true),
      },
    ] {
    let encrypted = engine
      .encrypt_for_client(
        client, "signed.request.jwt", "dir", "A256GCM", headers,
      )
      .unwrap()
    assert_true(
      open_request_object(encrypted, shared_secret=Some("secret")) is Err(_),
    )
  }
  let (key, _) = client.encryption_key("dir", "A256GCM").unwrap()
  let compressed = @jwe.encrypt(
    b"signed.request.jwt",
    key~,
    alg=Dir,
    enc=A256Gcm,
    iv=b"123456789012",
    compress=true,
  )
  assert_true(
    open_request_object(compressed, shared_secret=Some("secret")) is Err(_),
  )
}
