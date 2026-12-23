///|
/// S11: certificate-bound access tokens (RFC 8705 §3.1). A token issued while
/// the deployment trusts a forwarded client certificate carries
/// `cnf."x5t#S256"`, and every later use must present the same certificate.

///|
fn mtls_engine(now : Ref[Int64], bound : Bool) -> AuthorizationServer {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client(), confidential_client()],
    trust_proxy_client_cert=true,
    certificate_bound_access_tokens=bound,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s11-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
test "a certificate-bound token needs the same certificate" {
  let engine = mtls_engine(Ref(1000L), true)
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(
      code,
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      mtls_cert=Some("thumb-a"),
    )
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  assert_true(engine.userinfo(access) is Err({ error: "invalid_token", .. }))
  assert_true(
    engine.userinfo(access, mtls_cert=Some("thumb-b"))
    is Err({ error: "invalid_token", .. }),
  )
  assert_true(engine.userinfo(access, mtls_cert=Some("thumb-a")) is Ok(_))
  // The resource server is told what to check.
  guard engine.introspect(access, "demo-web") is { "cnf": Object(cnf), .. } else {
    fail("expected a cnf member")
  }
  assert_eq(cnf.get("x5t#S256"), Some(Json::string("thumb-a")))
}

///|
test "a certificate-bound refresh token needs the same certificate" {
  let engine = mtls_engine(Ref(1000L), true)
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(
      code,
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      mtls_cert=Some("thumb-a"),
    )
    .unwrap()
  guard tokens is { "refresh_token": String(refresh), .. } else {
    fail("expected a refresh token")
  }
  assert_true(
    engine.refresh(refresh, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
  // A rejected attempt must not spend the token it could not prove.
  let rotated = engine
    .refresh(refresh, "demo-web", mtls_cert=Some("thumb-a"))
    .unwrap()
  guard rotated is { "access_token": String(access), .. } else {
    fail("expected a rotated access token")
  }
  assert_true(engine.userinfo(access, mtls_cert=Some("thumb-a")) is Ok(_))
  assert_true(engine.userinfo(access) is Err({ error: "invalid_token", .. }))
}

///|
test "certificate binding requires the provider option" {
  let engine = mtls_engine(Ref(1000L), false)
  let tokens = engine
    .client_credentials(
      "confidential-app",
      Some("openid profile"),
      client_secret=Some("client-secret"),
      mtls_cert=Some("thumb-a"),
    )
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  let introspected = engine.introspect(access, "confidential-app")
  assert_true(introspected is { "active": True, .. })
  // Without the option the certificate is ignored rather than half-applied.
  assert_false(introspected is { "cnf": _, .. })
}

///|
test "DPoP and certificate bindings share one cnf member" {
  let engine = mtls_engine(Ref(1000L), true)
  let tokens = engine
    .client_credentials(
      "confidential-app",
      Some("openid profile"),
      client_secret=Some("client-secret"),
      dpop_jkt=Some("jkt-1"),
      mtls_cert=Some("thumb-a"),
    )
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  guard engine.introspect(access, "confidential-app")
    is { "cnf": Object(cnf), .. } else {
    fail("expected a cnf member")
  }
  assert_eq(cnf.get("jkt"), Some(Json::string("jkt-1")))
  assert_eq(cnf.get("x5t#S256"), Some(Json::string("thumb-a")))
}

///|
test "certificate binding without a trusted proxy is refused" {
  assert_true(
    Provider::new(
      "https://id.example.com",
      [demo_client()],
      certificate_bound_access_tokens=true,
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidConfig(_)),
  )
}

///|
test "metadata publishes certificate-bound tokens only when enforced" {
  let base = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_false(
    base.metadata() is { "tls_client_certificate_bound_access_tokens": _, .. },
  )
  let bound = mtls_engine(Ref(1000L), true)
  assert_true(
    bound.provider.metadata()
    is { "tls_client_certificate_bound_access_tokens": True, .. },
  )
}
