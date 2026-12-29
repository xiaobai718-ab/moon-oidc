///|
test "registered signing algorithms control ID Token UserInfo introspection and JARM" {
  for
    alg in [
      "ES256", "ES384", "ES512", "Ed25519", "EdDSA", "HS256", "HS384", "HS512",
    ] {
    let secret = "interop-client-secret-01234567890123456789012345678901234567890123456789"
    let key = if alg.has_prefix("HS") {
      JoseKey::new({
        "kty": "oct",
        "k": Json::string(
          @base64.encode(@utf8.encode(secret), url_safe=true, padding=false),
        ),
      }).unwrap()
    } else {
      JoseKey::new(generate_signing_jwk(alg, "signing-test").unwrap()).unwrap()
    }
    let client = {
      ..demo_client(),
      response_types: ["code", "code id_token"],
      jwt_secret: Some(secret),
      auth_method: client_auth_secret_jwt,
      jose: ClientJose::new(id_token_alg=alg).unwrap(),
      userinfo_signed_response_alg: Some(alg),
      introspection_signed_response_alg: Some(alg),
      authorization_signed_response_alg: Some(alg),
    }
    let enabled = EnabledJwa::new(
      id_token_signing=Some(jose_signing_algorithms()),
      userinfo_signing=Some(jose_signing_algorithms()),
      introspection_signing=Some(jose_signing_algorithms()),
      authorization_signing=Some(jose_signing_algorithms()),
    ).unwrap()
    let provider = Provider::new(
      "https://id.example.com",
      [client],
      features=Features::all_enabled(),
      enabled_jwa=enabled,
      response_types=["code", "code id_token"],
    ).unwrap()
    let count = Ref(0)
    let engine = AuthorizationServer::new(
      provider,
      accounts=test_accounts(),
      clock=() => 1000L,
      random=() => {
        count.val += 1
        "signing-" + count.val.to_string()
      },
      sign=_ => abort("Legacy signer must not be used"),
    )
    engine.set_jose_signer((claims, selected, typ) => {
      key.sign(claims, selected, typ~)
    })
    let request = {
      ..valid_request(),
      response_type: "code id_token",
      nonce: Some("nonce"),
    }
    let id = engine.begin(request, "browser").unwrap()
    let response = engine
      .login(id, "browser", Some("demo-user"), consent=true)
      .unwrap()
    let token = response.parameter("id_token").unwrap()
    guard key.verify(token, [alg]).unwrap() is Object(claims) else {
      fail("claims")
    }
    assert_eq(
      claims.get("c_hash"),
      Some(
        Json::string(
          engine.id_token_hash("demo-web", response.parameter("code").unwrap()),
        ),
      ),
    )
    let access = engine
      .issue_access_token(
        provider.validate_authorization(valid_request()).unwrap(),
        "demo-user",
        1000L,
        None,
        None,
      )
      .unwrap()
    guard engine.userinfo_response(access).unwrap() is Jwt(userinfo) else {
      fail("userinfo JWT")
    }
    assert_true(key.verify(userinfo, [alg]) is Ok(_))
    guard engine.introspect_response(access, "demo-web").unwrap()
      is Signed(introspection) else {
      fail("introspection JWT")
    }
    assert_true(key.verify(introspection, [alg]) is Ok(_))
    let jarm = engine
      .seal_response(request.redirect_uri, "demo-web", "query.jwt", [
        ("code", "test-code"),
      ])
      .unwrap()
    assert_true(key.verify(jarm.parameter("response").unwrap(), [alg]) is Ok(_))
  }
}

///|
test "signing failures propagate and never downgrade JARM or its encryption" {
  let client = {
    ..demo_client(),
    authorization_signed_response_alg: Some("ES256"),
  }
  let engine = AuthorizationServer::new(
    Provider::new(
      "https://id.example.com",
      [client],
      features=Features::all_enabled(),
    ).unwrap(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "unused",
    sign=_ => abort("No algorithm fallback"),
  )
  assert_true(
    engine.seal_response(
      valid_request().redirect_uri,
      "demo-web",
      "query.jwt",
      [("code", "must-not-leak")],
    )
    is Err({ error: "server_error", .. }),
  )
  engine.set_jose_signer((_, _, _) => Err("Signing service unavailable"))
  assert_true(
    engine.signed_id_token("demo-web", { "sub": "demo-user" })
    is Err({ error: "server_error", .. }),
  )
}

///|
test "dynamic general JWKS and signing preferences survive registration and adapter restoration" {
  let key = JoseKey::new(generate_signing_jwk("Ed25519", "ed-client").unwrap()).unwrap()
  let raw : Json = {
    "redirect_uris": ["https://rp.example/callback"],
    "scope": "openid",
    "token_endpoint_auth_method": "private_key_jwt",
    "token_endpoint_auth_signing_alg": "EdDSA",
    "id_token_signed_response_alg": "Ed25519",
    "jwks": { "keys": Json::array([key.public_json()]) },
  }
  let registration = parse_client_registration(raw, "ed-client", None, None).unwrap()
  assert_eq(registration.client.jose.id_token_alg(), "Ed25519")
  assert_eq(registration.client.jose.auth_alg(), Some("EdDSA"))
  let restored = client_restore(client_entry(registration.client)).unwrap()
  assert_eq(restored.jose, registration.client.jose)
  assert_eq(restored.jose_public_keys(), [key.public_json()])
  let token = key
    .sign(
      {
        "iss": "ed-client",
        "sub": "ed-client",
        "aud": "https://id.example.com",
        "exp": 2000,
        "jti": "ed-client-assertion",
      },
      "EdDSA",
    )
    .unwrap()
  assert_true(
    verify_client_assertion(
      restored, token, "https://id.example.com/token", "https://id.example.com",
      1000L,
    )
    is Some(_),
  )
  guard registration.metadata is Object(fields) else { fail("metadata") }
  assert_eq(
    fields.get("id_token_signed_response_alg"),
    Some(Json::string("Ed25519")),
  )
}
