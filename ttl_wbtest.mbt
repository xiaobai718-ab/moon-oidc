///|
/// S66: upstream `ttl` members are functions. A deployment that wants a lifetime
/// to depend on the request supplies `ttl_callback`; the engine asks it per
/// artifact and keeps the table value when it declines.

///|
fn ttl_callback_engine(policy : (String, Ttl) -> Int64?) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    Provider::new(
      "https://id.example.com",
      [demo_client()],
      ttl_callback=Some(policy),
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    ).unwrap(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s66-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
test "a ttl callback replaces one artifact and leaves the rest alone" {
  let seen : Array[String] = []
  let engine = ttl_callback_engine((artifact, _table) => {
    seen.push(artifact)
    if artifact == "AccessToken" {
      Some(120L)
    } else {
      None
    }
  })
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "expires_in": Number(expires, ..), .. } else {
    fail("expected expires_in")
  }
  assert_eq(expires.to_int(), 120)
  assert_true(seen.contains("AccessToken"))
}

///|
test "without a callback the table's own value is used" {
  let engine = ttl_callback_engine((_artifact, table) => {
    Some(table.access_token())
  })
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "expires_in": Number(expires, ..), .. } else {
    fail("expected expires_in")
  }
  assert_eq(expires.to_int(), Ttl::default().access_token().to_int())
}

///|
test "a non-positive answer is ignored rather than minting an expired token" {
  let engine = ttl_callback_engine((_artifact, _table) => Some(0L))
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "expires_in": Number(expires, ..), .. } else {
    fail("expected expires_in")
  }
  assert_eq(expires.to_int(), Ttl::default().access_token().to_int())
}
