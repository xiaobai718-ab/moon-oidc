///|
/// S16: encrypted ID Tokens (OIDC Core 5.2). A client that registers
/// `id_token_encrypted_response_alg` gets the signed JWT as the plaintext of a
/// JWE, sealed to its registered key.

///|
fn encrypted_client(jwk : Jwk) -> Client {
  {
    client_id: "demo-web",
    redirect_uris: ["http://127.0.0.1:8080/callback"],
    scopes: ["openid", "profile", "email"],
    auth_method: client_auth_none,
    secret_hash: None,
    jwt_secret: None,
    jwks: [jwk],
    tls_client_subject: None,
    backchannel_logout_uri: None,
    post_logout_redirect_uris: [],
    id_token_encrypted_response_alg: Some("RSA-OAEP-256"),
    id_token_encrypted_response_enc: Some("A256GCM"),
  }
}

///|
fn encrypted_engine(now : Ref[Int64], jwk : Jwk) -> AuthorizationServer {
  let count = Ref(0)
  let provider = match
    Provider::new("https://id.example.com", [encrypted_client(jwk)]) {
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
fn open_id_token(token : String, key : @rsa.PrivateKey) -> Json raise {
  let plain = @jwe.decrypt(
    token,
    key=@jwe.Identity::Rsa(key),
    alg=@jwe.Alg::of("RSA-OAEP-256"),
    enc=@jwe.A256Gcm,
  )
  @json.parse(@utf8.decode(plain))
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
        id_token_encrypted_response_enc: Some("A128GCM"),
      },
      { ..encrypted_client(jwk), jwks: [], },
      { ..encrypted_client(jwk), id_token_encrypted_response_alg: None, },
    ] {
    assert_true(Provider::new(issuer, [client]) is Err(InvalidClient(_)))
  }
  // The metadata advertises exactly what this build can seal.
  let metadata = Provider::new(issuer, [encrypted_client(jwk)])
    .unwrap()
    .metadata()
  assert_true(
    metadata
    is {
      "id_token_encryption_alg_values_supported": [
        String("RSA-OAEP"),
        String("RSA-OAEP-256"),
      ],
      "id_token_encryption_enc_values_supported": [String("A256GCM")],
      ..
    },
  )
}
