///|
fn s7_engine(now : Ref[Int64], captured : Ref[Json]) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s7-id-" + count.val.to_string()
    },
    sign=claims => {
      captured.val = claims
      claims.stringify()
    },
  )
}

///|
test "access tokens carry aud scope client_id and jti" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let engine = s7_engine(now, captured)
  let request = provider().validate_authorization(valid_request()).unwrap()
  let token = engine
    .issue_access_token(request, "demo-user", 1000L, None, None)
    .unwrap()
  guard captured.val is Object(fields) else { fail("expected access claims") }
  assert_eq(fields.get("aud"), Some(Json::string("demo-web")))
  assert_eq(fields.get("client_id"), Some(Json::string("demo-web")))
  assert_eq(fields.get("sub"), Some(Json::string("demo-user")))
  assert_eq(fields.get("scope"), Some(Json::string("openid profile")))
  assert_eq(fields.get("iss"), Some(Json::string("https://id.example.com")))
  assert_true(fields.contains("iat") && fields.contains("exp"))
  guard fields.get("jti") is Some(String(_)) else {
    fail("access token has no jti")
  }
  assert_true(engine.introspect(token, "demo-web") is { "active": True, .. })
}

///|
test "a DPoP-bound access token requires the same jkt" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let engine = s7_engine(now, captured)
  let request = provider().validate_authorization(valid_request()).unwrap()
  let token = engine
    .issue_access_token(request, "demo-user", 1000L, None, Some("jkt-bound"))
    .unwrap()
  assert_true(engine.userinfo(token) is Err({ error: "invalid_token", .. }))
  assert_true(
    engine.userinfo(token, dpop_jkt=Some("other-jkt"))
    is Err({ error: "invalid_token", .. }),
  )
  assert_true(engine.userinfo(token, dpop_jkt=Some("jkt-bound")) is Ok(_))
  guard captured.val is Object(fields) else { fail("expected access claims") }
  guard fields.get("cnf") is Some(Object(cnf)) else {
    fail("expected cnf claim")
  }
  assert_eq(cnf.get("jkt"), Some(Json::string("jkt-bound")))
}

///|
test "a DPoP-bound refresh token requires the same key" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let engine = s7_engine(now, captured)
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(
      code,
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      dpop_jkt=Some("jkt-refresh"),
    )
    .unwrap()
  guard tokens
    is { "refresh_token": String(refresh), "token_type": String("DPoP"), .. } else {
    fail("expected a DPoP token pair")
  }
  assert_true(
    engine.refresh(refresh, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
  // A rejected attempt must not spend the token it could not prove.
  let rotated = engine
    .refresh(refresh, "demo-web", dpop_jkt=Some("jkt-refresh"))
    .unwrap()
  assert_true(rotated is { "token_type": String("DPoP"), .. })
}

///|
test "client_credentials can bind its token to a DPoP key" {
  let engine = mixed_engine(Ref(1000L))
  let tokens = engine
    .client_credentials(
      "confidential-app",
      Some("openid profile"),
      client_secret=Some("client-secret"),
      dpop_jkt=Some("jkt-client"),
    )
    .unwrap()
  guard tokens
    is { "access_token": String(access), "token_type": String("DPoP"), .. } else {
    fail("expected a DPoP token")
  }
  assert_true(
    engine.introspect(access, "confidential-app") is { "active": True, .. },
  )
}
