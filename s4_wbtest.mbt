///|
fn jar_claims(
  client_id : String,
  audience : String,
  redirect_uri : String,
  now : Int64,
  expires : Int64,
  object_client_id : String?,
  scope : String,
) -> Json {
  let object_id = match object_client_id {
    Some(object_id) => object_id
    None => client_id
  }
  {
    "iss": client_id,
    "aud": audience,
    "iat": Json::number(now.to_double()),
    "exp": Json::number(expires.to_double()),
    "client_id": object_id,
    "response_type": "code",
    "redirect_uri": redirect_uri,
    "scope": scope,
    "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    "code_challenge_method": "S256",
    "state": "jar-state",
    "nonce": "jar-nonce",
  }
}

///|
test "pushed authorization requests are one-time and preserve the request" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let pushed = engine.push_authorization(valid_request(), "demo-web").unwrap()
  guard pushed
    is {
      "request_uri": String(request_uri),
      "expires_in": Number(expires_in, ..),
      ..
    } else {
    fail("expected a request_uri")
  }
  assert_eq(expires_in.to_int(), 90)
  assert_true(request_uri.has_prefix("urn:ietf:params:oauth:request_uri:"))
  let request = engine
    .consume_pushed_authorization(request_uri, Some("demo-web"))
    .unwrap()
  assert_eq(request.client_id, "demo-web")
  assert_eq(request.response_type, "code")
  assert_eq(request.scope, "openid profile")
  assert_eq(request.state, Some("caller-state"))
  assert_eq(request.nonce, Some("caller-nonce"))
  // One-time use: a second lookup sees nothing.
  assert_true(
    engine.consume_pushed_authorization(request_uri, Some("demo-web"))
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "pushed authorization is bound to its client and expires" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let pushed = engine.push_authorization(valid_request(), "demo-web").unwrap()
  guard pushed is { "request_uri": String(request_uri), .. } else {
    fail("expected a request_uri")
  }
  // A wrong client must not consume the legitimate client's request.
  assert_true(
    engine.consume_pushed_authorization(request_uri, Some("attacker"))
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(
    engine.consume_pushed_authorization(request_uri, Some("demo-web")) is Ok(_),
  )
  let second = engine.push_authorization(valid_request(), "demo-web").unwrap()
  guard second is { "request_uri": String(expiring), .. } else {
    fail("expected a request_uri")
  }
  now.val = 1091L
  assert_true(
    engine.consume_pushed_authorization(expiring, Some("demo-web"))
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "request objects verify signatures audience and client binding" {
  let (key, jwk) = test_rsa()
  let client = private_key_jwt_client(jwk)
  let issuer = "https://id.example.com"
  let now = 1000L
  let claims = jar_claims(
    client.client_id,
    issuer,
    "http://127.0.0.1:8084/callback",
    now,
    now + 300,
    None,
    "openid",
  )
  let good = rs256_assertion(claims, key, jwk.kid)
  let request = authorization_request_from_request_object(
    client, good, issuer, now,
  ).unwrap()
  assert_eq(request.client_id, "key-jwt-app")
  assert_eq(request.redirect_uri, "http://127.0.0.1:8084/callback")
  assert_eq(request.response_mode, None)
  assert_eq(request.state, Some("jar-state"))
  assert_eq(request.nonce, Some("jar-nonce"))
  assert_eq(request_object_client_id(good), Some("key-jwt-app"))
  // A key that is not in the registered JWKS cannot sign the object.
  assert_true(
    authorization_request_from_request_object(
      client,
      rs256_assertion(claims, key, "unknown-kid"),
      issuer,
      now,
    )
    is Err({ error: "invalid_request", .. }),
  )
  // The audience is the issuer, not an arbitrary RP.
  let wrong_aud = jar_claims(
    client.client_id,
    "https://other.example.com",
    "http://127.0.0.1:8084/callback",
    now,
    now + 300,
    None,
    "openid",
  )
  assert_true(
    authorization_request_from_request_object(
      client,
      rs256_assertion(wrong_aud, key, jwk.kid),
      issuer,
      now,
    )
    is Err({ error: "invalid_request", .. }),
  )
  let expired = jar_claims(
    client.client_id,
    issuer,
    "http://127.0.0.1:8084/callback",
    now,
    now - 1,
    None,
    "openid",
  )
  assert_true(
    authorization_request_from_request_object(
      client,
      rs256_assertion(expired, key, jwk.kid),
      issuer,
      now,
    )
    is Err({ error: "invalid_request", .. }),
  )
  // The signed client_id cannot name another client.
  let mismatched = jar_claims(
    client.client_id,
    issuer,
    "http://127.0.0.1:8084/callback",
    now,
    now + 300,
    Some("other-client"),
    "openid",
  )
  assert_true(
    authorization_request_from_request_object(
      client,
      rs256_assertion(mismatched, key, jwk.kid),
      issuer,
      now,
    )
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "client_secret_jwt clients can sign request objects with HS256" {
  let client = client_secret_jwt_client()
  let issuer = "https://id.example.com"
  let now = 1000L
  let claims = jar_claims(
    client.client_id,
    issuer,
    "http://127.0.0.1:8083/callback",
    now,
    now + 300,
    None,
    "openid",
  )
  let jwt = hs256_assertion(claims, "shared-jwt-key")
  let request = authorization_request_from_request_object(
    client, jwt, issuer, now,
  ).unwrap()
  assert_eq(request.client_id, "secret-jwt-app")
  assert_eq(request.state, Some("jar-state"))
}

///|
test "a verified request object can be pushed and consumed" {
  let (key, jwk) = test_rsa()
  let client = private_key_jwt_client(jwk)
  let client_id = client.client_id
  let issuer = "https://id.example.com"
  let now = Ref(1000L)
  let claims = jar_claims(
    client_id,
    issuer,
    "http://127.0.0.1:8084/callback",
    now.val,
    now.val + 300,
    None,
    "openid",
  )
  let request = authorization_request_from_request_object(
    client,
    rs256_assertion(claims, key, jwk.kid),
    issuer,
    now.val,
  ).unwrap()
  let provider = Provider::new(
    issuer,
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = AuthorizationServer::new(
    provider,
    accounts=AccountStore::new([]).unwrap(),
    clock=() => now.val,
    random=() => "s4-par-id",
    sign=claims => claims.stringify(),
  )
  let pushed = engine.push_authorization(request, client_id).unwrap()
  guard pushed is { "request_uri": String(request_uri), .. } else {
    fail("expected a request_uri")
  }
  let restored = engine
    .consume_pushed_authorization(request_uri, Some(client_id))
    .unwrap()
  assert_eq(restored.client_id, client_id)
  assert_eq(restored.state, Some("jar-state"))
  assert_eq(restored.redirect_uri, "http://127.0.0.1:8084/callback")
}
