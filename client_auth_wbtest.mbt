///|
/// A confidential client registration. The secret is only present as a PBKDF2
/// record, and the method decides whether Basic or form-field credentials are
/// accepted at the token endpoint.
fn confidential_client() -> Client {
  {
    client_id: "confidential-app",
    redirect_uris: ["http://127.0.0.1:8082/callback"],
    scopes: ["openid", "profile"],
    auth_method: client_auth_basic,
    secret_hash: Some(
      hash_password("client-secret", b"0123456789abcdef", iterations=10_000),
    ),
    post_logout_redirect_uris: [],
  }
}

///|
test "client authentication method and secret record must agree" {
  let base = demo_client()
  // A public client may not carry a secret record.
  assert_true(
    Provider::new("https://id.example.com", [
      { ..base, secret_hash: Some("pbkdf2-sha256$10000$AA$AA"), },
    ])
    is Err(InvalidClient("demo-web")),
  )
  // A confidential client needs its record.
  assert_true(
    Provider::new("https://id.example.com", [
      { ..base, auth_method: client_auth_basic, },
    ])
    is Err(InvalidClient("demo-web")),
  )
  // A record that is not a PBKDF2 hash is a configuration error, not a
  // client that silently falls back to no authentication.
  assert_true(
    Provider::new("https://id.example.com", [
      { ..base, auth_method: client_auth_post, secret_hash: Some("plain"), },
    ])
    is Err(InvalidClient("demo-web")),
  )
  // An unknown method is refused.
  assert_true(
    Provider::new("https://id.example.com", [
      {
        ..base,
        auth_method: "private_key_jwt",
        secret_hash: Some("pbkdf2-sha256$10000$AA$AA"),
      },
    ])
    is Err(InvalidClient("demo-web")),
  )
  assert_true(
    Provider::new("https://id.example.com", [confidential_client()]) is Ok(_),
  )
}

///|
test "token endpoint client authentication" {
  let provider = Provider::new("https://id.example.com", [
    demo_client(),
    confidential_client(),
  ]).unwrap()
  // Public clients authenticate by client_id alone.
  assert_true(
    provider.authenticate_client("demo-web", None) is Ok(client) &&
    client.client_id == "demo-web",
  )
  assert_true(
    provider.authenticate_client("demo-web", Some("anything"))
    is Err({ error: "invalid_client", .. }),
  )
  // Confidential clients must present the matching secret.
  assert_true(
    provider.authenticate_client("confidential-app", Some("client-secret"))
    is Ok(_),
  )
  assert_true(
    provider.authenticate_client("confidential-app", Some("client-secret "))
    is Err({ error: "invalid_client", .. }),
  )
  assert_true(
    provider.authenticate_client("confidential-app", None)
    is Err({ error: "invalid_client", .. }),
  )
  assert_true(
    provider.authenticate_client("unknown", None)
    is Err({ error: "invalid_client", .. }),
  )
  assert_eq(provider.client_auth_methods(), ["none", "client_secret_basic"])
}

///|
fn mixed_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    Provider::new("https://id.example.com", [
      demo_client(),
      confidential_client(),
    ]).unwrap(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "confidential-id-" + count.val.to_string()
    },
    sign=_ => "test-only-signature",
  )
}

///|
fn confidential_code(engine : AuthorizationServer) -> String {
  let request : AuthorizationRequest = {
    ..valid_request(),
    client_id: "confidential-app",
    redirect_uri: "http://127.0.0.1:8082/callback",
    scope: "openid profile",
  }
  let id = engine.begin(request, "browser").unwrap()
  let (_, query) = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  // The redirect query is the public result: "code=<code>&state=<state>".
  // Drop the state pair before reading the code value.
  query.unwrap().split("&").collect()[0].split("=").collect()[1].to_owned()
}

///|
test "confidential client exchange requires the registered secret" {
  let engine = mixed_engine(Ref(1000L))
  let code = confidential_code(engine)
  assert_true(
    engine.exchange(
      code,
      "confidential-app",
      "http://127.0.0.1:8082/callback",
      verifier,
      client_secret=Some("client-secret"),
    )
    is Ok(_),
  )
}

///|
test "wrong client secret burns the code instead of leaving it usable" {
  let engine = mixed_engine(Ref(1000L))
  let code = confidential_code(engine)
  assert_true(
    engine.exchange(
      code,
      "confidential-app",
      "http://127.0.0.1:8082/callback",
      verifier,
      client_secret=Some("wrong"),
    )
    is Err({ error: "invalid_client", .. }),
  )
  assert_true(
    engine.exchange(
      code,
      "confidential-app",
      "http://127.0.0.1:8082/callback",
      verifier,
      client_secret=Some("client-secret"),
    )
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "public clients cannot add a secret and confidential clients cannot omit one" {
  let engine = mixed_engine(Ref(1000L))
  let web = issue_code(engine)
  assert_true(
    engine.exchange(
      web,
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      client_secret=Some("anything"),
    )
    is Err({ error: "invalid_client", .. }),
  )
  let code = confidential_code(engine)
  assert_true(
    engine.exchange(
      code, "confidential-app", "http://127.0.0.1:8082/callback", verifier,
    )
    is Err({ error: "invalid_client", .. }),
  )
}

///|
test "metadata advertises only the client authentication methods in use" {
  let public_only = provider().metadata()
  guard public_only is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["token_endpoint_auth_methods_supported"], ["none"])
  let mixed = Provider::new("https://id.example.com", [
      demo_client(),
      confidential_client(),
    ])
    .unwrap()
    .metadata()
  guard mixed is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["token_endpoint_auth_methods_supported"], [
    "none", "client_secret_basic",
  ])
}
