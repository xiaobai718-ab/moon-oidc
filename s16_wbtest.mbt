///|
/// S16: encrypted ID Tokens (OIDC Core 5.2). A client that registers
/// `id_token_encrypted_response_alg` gets the signed JWT as the plaintext of a
/// JWE, sealed to its registered key.

///|
fn encrypted_client(jwk : Jwk) -> Client {
  {
    client_id: "demo-web",
    application_type: "web",
    client_name: None,
    grant_types: ["authorization_code"],
    response_modes: [],
    default_max_age: None,
    redirect_uris: ["http://127.0.0.1:8080/callback"],
    scopes: ["openid", "profile", "email"],
    response_types: ["code", "code id_token"],
    subject_type: "public",
    sector_identifier_uri: None,
    sector_identifier: None,
    auth_method: client_auth_none,
    secret_hash: None,
    jwt_secret: None,
    jwks: [jwk],
    tls_client_subject: None,
    backchannel_logout_uri: None,
    backchannel_logout_session_required: false,
    post_logout_redirect_uris: [],
    client_notification_endpoint: None,
    id_token_encrypted_response_alg: Some("RSA-OAEP-256"),
    introspection_signed_response_alg: None,
    userinfo_signed_response_alg: None,
    userinfo_encrypted_response_alg: None,
    userinfo_encrypted_response_enc: None,
    introspection_encrypted_response_alg: None,
    introspection_encrypted_response_enc: None,
    authorization_signed_response_alg: None,
    authorization_encrypted_response_alg: None,
    authorization_encrypted_response_enc: None,
    request_object_signing_alg: None,
    require_signed_request_object: false,
    require_pushed_authorization_requests: false,
    request_object_encryption_alg: None,
    request_object_encryption_enc: None,
    dpop_bound_access_tokens: false,
    tls_client_certificate_bound_access_tokens: false,
    default_acr_values: [],
    require_auth_time: false,
    extra_metadata: Map([]),
    jose: ClientJose::default(),
    tls_subject_selector: None,
    ciba: CibaClient::default(),
    id_token_encrypted_response_enc: Some("A256GCM"),
  }
}

///|
fn encrypted_engine(now : Ref[Int64], jwk : Jwk) -> AuthorizationServer {
  let count = Ref(0)
  let provider = match
    Provider::new(
      "https://id.example.com",
      [encrypted_client(jwk)],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    ) {
    Ok(provider) => provider
    Err(error) => abort("provider rejected the client: " + error.message())
  }
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      // Distinct values keep the content key, nonce and OAEP seed apart.
      "s16-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
fn open_id_token_with(
  token : String,
  key : @rsa.PrivateKey,
  enc : @jwe.Enc,
) -> Json raise {
  let plain = @jwe.decrypt(
    token,
    key=@jwe.Identity::Rsa(key),
    alg=@jwe.Alg::of("RSA-OAEP-256"),
    enc~,
  )
  @json.parse(@utf8.decode(plain))
}

///|
fn open_id_token(token : String, key : @rsa.PrivateKey) -> Json raise {
  open_id_token_with(token, key, @jwe.A256Gcm)
}

///|
test "the token endpoint returns an encrypted ID Token when asked" {
  let record = generate_key("enc-1", 1000L)
  let key = record.private_key()
  let jwk : Jwk = { kid: record.kid, n: record.n, e: record.e, }
  let engine = encrypted_engine(Ref(1000L), jwk)
  let code = issue_code(engine)
  let tokens = match
    engine.exchange(code, "demo-web", valid_request().redirect_uri, verifier) {
    Ok(tokens) => tokens
    Err(error) =>
      fail("exchange failed: " + error.error + ": " + error.error_description)
  }
  guard tokens is { "id_token": String(id_token), .. } else {
    fail("expected an ID Token")
  }
  // A JWE in compact serialization has five parts.
  assert_eq(id_token.split(".").collect().length(), 5)
  let claims = open_id_token(id_token, key) catch {
    _ => fail("the ID Token does not open with the client key")
  }
  assert_true(claims is { "sub": String("demo-user"), .. })
  assert_true(claims is { "aud": String("demo-web"), .. })
}

///|
test "a hybrid response encrypts the front-channel ID Token too" {
  let record = generate_key("enc-2", 1000L)
  let key = record.private_key()
  let jwk : Jwk = { kid: record.kid, n: record.n, e: record.e, }
  let engine = encrypted_engine(Ref(1000L), jwk)
  let request : AuthorizationRequest = {
    ..valid_request(),
    response_type: "code id_token",
    response_mode: Some("fragment"),
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let id_token = response.parameter("id_token").unwrap()
  assert_eq(id_token.split(".").collect().length(), 5)
  let claims = open_id_token(id_token, key) catch {
    _ => fail("the ID Token does not open with the client key")
  }
  // `c_hash` travels inside the encrypted token, not next to it.
  assert_true(claims is { "c_hash": String(_), .. })
}

///|
test "a client without the metadata keeps a plain signed ID Token" {
  let engine = test_engine(Ref(1000L))
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "id_token": String(id_token), .. } else {
    fail("expected an ID Token")
  }
  assert_true(id_token.split(".").collect().length() != 5)
}

///|
test "encrypted ID Tokens need a key and a supported algorithm" {
  let record = generate_key("enc-3", 1000L)
  let jwk : Jwk = { kid: record.kid, n: record.n, e: record.e, }
  let issuer = "https://id.example.com"
  for
    client in [
      {
        ..encrypted_client(jwk),
        id_token_encrypted_response_alg: Some("RSA1_5"),
      },
      {
        ..encrypted_client(jwk),
        id_token_encrypted_response_enc: Some("unsupported"),
      },
      { ..encrypted_client(jwk), jwks: [], },
      { ..encrypted_client(jwk), id_token_encrypted_response_alg: None, },
    ] {
    assert_true(
      Provider::new(
        issuer,
        [client],
        features=Features::all_enabled(),
        formats=Formats::new(access_token=Some("jwt")).unwrap(),
      )
      is Err(InvalidClient(_)),
    )
  }
  // The metadata advertises exactly what this build can seal.
  let metadata = Provider::new(
      issuer,
      [encrypted_client(jwk)],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    .unwrap()
    .metadata()
  assert_true(
    metadata
    is {
      "id_token_encryption_alg_values_supported": [
        String("A128KW"),
        String("A256KW"),
        String("ECDH-ES"),
        String("RSA-OAEP"),
        String("RSA-OAEP-256"),
        String("dir"),
      ],
      "id_token_encryption_enc_values_supported": [
        String("A128CBC-HS256"),
        String("A128GCM"),
        String("A256CBC-HS512"),
        String("A256GCM"),
      ],
      ..
    },
  )
}

///|
/// An engine whose client registers the given metadata, so a test can pick the
/// content-encryption algorithm it seals with.
fn encrypted_engine_with(
  now : Ref[Int64],
  client : Client,
) -> AuthorizationServer {
  let count = Ref(0)
  let provider = match
    Provider::new(
      enabled_jwa=EnabledJwa::new(
        id_token_encryption_enc=Some(jwa_supported_encryption_enc()),
      ).unwrap(),
      "https://id.example.com",
      [client],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    ) {
    Ok(provider) => provider
    Err(error) => abort("provider rejected the client: " + error.message())
  }
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s16-cbc-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
test "the CBC-HMAC content-encryption family seals and opens" {
  for
    (enc_name, enc) in [
      ("A128CBC-HS256", @jwe.A128CbcHs256),
      ("A192CBC-HS384", @jwe.A192CbcHs384),
      ("A256CBC-HS512", @jwe.A256CbcHs512),
    ] {
    let record = generate_key("cbc-" + enc_name, 1000L)
    let key = record.private_key()
    let jwk : Jwk = { kid: record.kid, n: record.n, e: record.e, }
    let client = {
      ..encrypted_client(jwk),
      id_token_encrypted_response_enc: Some(enc_name),
    }
    let engine = encrypted_engine_with(Ref(1000L), client)
    let code = issue_code(engine)
    let tokens = engine
      .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
      .unwrap()
    guard tokens is { "id_token": String(id_token), .. } else {
      fail("expected an ID Token sealed with " + enc_name)
    }
    assert_eq(id_token.split(".").collect().length(), 5)
    let claims = open_id_token_with(id_token, key, enc) catch {
      _ =>
        fail("the " + enc_name + " ID Token does not open with the client key")
    }
    assert_true(claims is { "aud": String("demo-web"), .. })
    assert_true(claims is { "sub": String("demo-user"), .. })
  }
}
