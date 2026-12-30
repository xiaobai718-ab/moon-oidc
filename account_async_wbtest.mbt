///|
async test "async account adapter authenticates, resolves claims context and propagates errors" {
  let contexts : Array[AccountClaimsContext] = []
  let alice : Account = {
    subject: "demo-user",
    username: "alice",
    password_hash: "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$not-a-real-key",
    name: Some("Async Alice"),
    email: Some("async@example.test"),
    email_verified: true,
  }
  let adapter : AsyncAccountAdapter = {
    find_account: async fn(subject) {
      @async.sleep(1)
      if subject == "demo-user" {
        Ok(Some(alice))
      } else {
        Ok(None)
      }
    },
    authenticate: async fn(username, password) {
      @async.sleep(1)
      if username.is_empty() || password.is_empty() {
        return Err("credentials required")
      }
      if username == "alice" && password == "pw" {
        Ok(Some(alice))
      } else {
        Ok(None)
      }
    },
    claims: async fn(subject) {
      @async.sleep(1)
      Ok(
        Some({
          "sub": Json::string(subject),
          "name": Json::string("Async Alice"),
          "email": Json::string("async@example.test"),
          "email_verified": Json::boolean(true),
        }),
      )
    },
    count: async fn() {
      @async.sleep(1)
      Ok(1)
    },
    claims_context: Some(async fn(context) {
      @async.sleep(1)
      contexts.push(context)
      Ok(
        Some({
          "sub": Json::string(context.subject),
          "name": Json::string("Context Alice"),
        }),
      )
    }),
  }
  let store = AccountStore::from_async_adapter(adapter)
  match store.authenticate_async("alice", "pw") {
    Ok(Some(account)) => assert_eq(account.subject, "demo-user")
    _ => fail("expected async authentication")
  }
  assert_true(store.authenticate_async("alice", "bad") is Ok(None))
  assert_true(store.authenticate_async("", "") is Err("credentials required"))
  match store.account_async("demo-user") {
    Ok(Some(account)) => assert_eq(account.name, Some("Async Alice"))
    _ => fail("expected async account lookup")
  }
  assert_true(store.account_async("missing") is Ok(None))
  match store.claims_async("demo-user", ["openid", "profile"]) {
    Ok(Some(claims)) => {
      assert_eq(claims.get("name"), Some(Json::string("Async Alice")))
      assert_false(claims.contains("email"))
    }
    _ => fail("expected async filtered claims")
  }
  match
    store.resolve_claims_async({
      subject: "demo-user",
      purpose: "userinfo",
      client_id: Some("demo-web"),
      scopes: ["openid", "profile"],
      requested: None,
      rejected: ["name"],
      token: Some("token-1"),
    }) {
    Ok(Some(claims)) =>
      assert_eq(claims.get("name"), Some(Json::string("Context Alice")))
    _ => fail("expected async claims context result")
  }
  assert_eq(contexts.length(), 1)
  assert_eq(contexts[0].purpose, "userinfo")
  assert_eq(contexts[0].client_id, Some("demo-web"))
  assert_eq(contexts[0].token, Some("token-1"))
  assert_eq(contexts[0].rejected, ["name"])
  // Raised backend failures are converted to Err instead of escaping.
  let failing : AsyncAccountAdapter = {
    find_account: async fn(_) {
      @async.sleep(1)
      fail("boom")
    },
    authenticate: async fn(_, _) {
      @async.sleep(1)
      fail("boom")
    },
    claims: async fn(_) {
      @async.sleep(1)
      fail("boom")
    },
    count: async fn() {
      @async.sleep(1)
      fail("boom")
    },
    claims_context: None,
  }
  let broken = AccountStore::from_async_adapter(failing)
  assert_true(broken.account_async("x") is Err("account adapter failed"))
  assert_true(
    broken.authenticate_async("x", "y") is Err("account adapter failed"),
  )
  assert_true(
    broken.claims_async("x", ["profile"]) is Err("account adapter failed"),
  )
}

///|
async test "userinfo async uses async account claims while sync path keeps static adapter" {
  let contexts : Array[AccountClaimsContext] = []
  let async_claims : AsyncAccountAdapter = {
    find_account: async fn(_) {
      @async.sleep(1)
      Ok(None)
    },
    authenticate: async fn(_, _) {
      @async.sleep(1)
      Ok(None)
    },
    claims: async fn(subject) {
      @async.sleep(1)
      Ok(
        Some({
          "sub": Json::string(subject),
          "name": Json::string("Async Alice"),
          "email": Json::string("async@example.test"),
          "email_verified": Json::boolean(true),
        }),
      )
    },
    count: async fn() {
      @async.sleep(1)
      Ok(2)
    },
    claims_context: Some(async fn(context) {
      @async.sleep(1)
      contexts.push(context)
      Ok(
        Some({
          "sub": Json::string(context.subject),
          "name": Json::string("Async Alice"),
          "email": Json::string("async@example.test"),
          "email_verified": Json::boolean(true),
        }),
      )
    }),
  }
  let accounts = test_accounts().with_async_adapter(async_claims)
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider(),
    accounts~,
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "acct-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let code = issue_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected access token")
  }
  // Sync path uses the static store records.
  let sync_info = engine.userinfo(access).unwrap()
  guard sync_info is Object(sync_fields) else { fail("expected userinfo") }
  assert_eq(sync_fields.get("name"), Some(Json::string("Alice (test)")))
  // Async path uses the async adapter and preserves the request context.
  let async_info = match engine.userinfo_async(access) {
    Ok(info) => info
    Err(error) => fail(error.error_description)
  }
  guard async_info is Object(async_fields) else {
    fail("expected async userinfo")
  }
  assert_eq(async_fields.get("name"), Some(Json::string("Async Alice")))
  assert_true(contexts.length() == 1)
  assert_eq(contexts[0].purpose, "userinfo")
  assert_eq(contexts[0].client_id, Some("demo-web"))
  assert_true(contexts[0].scopes.contains("profile"))
  // Adapter failure propagates as server_error instead of falling back.
  let failing : AsyncAccountAdapter = {
    find_account: async fn(_) {
      @async.sleep(1)
      Ok(None)
    },
    authenticate: async fn(_, _) {
      @async.sleep(1)
      Ok(None)
    },
    claims: async fn(_) {
      @async.sleep(1)
      Err("backend down")
    },
    count: async fn() {
      @async.sleep(1)
      Ok(0)
    },
    claims_context: None,
  }
  let failing_accounts = test_accounts().with_async_adapter(failing)
  let failing_engine = AuthorizationServer::new(
    provider(),
    accounts=failing_accounts,
    clock=() => 1000L,
    random=() => "acct-fail",
    sign=claims => claims.stringify(),
  )
  let failing_code = issue_code(failing_engine)
  let failing_tokens = failing_engine
    .exchange(failing_code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard failing_tokens is { "access_token": String(failing_access), .. } else {
    fail("expected access token")
  }
  assert_true(
    failing_engine.userinfo_async(failing_access)
    is Err({ error: "server_error", .. }),
  )
}

///|
async test "prefetched async account claims reach ID Tickets across code and refresh" {
  let async_claims : AsyncAccountAdapter = {
    find_account: async fn(_) {
      @async.sleep(1)
      Ok(None)
    },
    authenticate: async fn(_, _) {
      @async.sleep(1)
      Ok(None)
    },
    claims: async fn(subject) {
      @async.sleep(1)
      Ok(
        Some({
          "sub": Json::string(subject),
          "name": Json::string("Prefetched Alice"),
        }),
      )
    },
    count: async fn() {
      @async.sleep(1)
      Ok(2)
    },
    claims_context: Some(async fn(context) {
      @async.sleep(1)
      Ok(
        Some({
          "sub": Json::string(context.subject),
          "name": Json::string("Prefetched Alice"),
        }),
      )
    }),
  }
  let accounts = test_accounts().with_async_adapter(async_claims)
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider(),
    accounts~,
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "prefetch-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let request = {
    ..valid_request(),
    scope: "openid profile offline_access",
    prompt: Some("consent"),
    claims: Some("{\"id_token\":{\"name\":{\"essential\":true}}}"),
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let ticket = match engine.consume(code) {
    Some(ticket) => ticket
    None => fail("expected consumed code ticket")
  }
  match engine.prefetch_code_claims_async(ticket) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  let tokens = engine
    .redeem(ticket, "demo-web", request.redirect_uri, verifier)
    .unwrap()
  engine.clear_account_claims_cache()
  guard tokens
    is { "refresh_token": String(refresh), "id_token": String(id_token), .. } else {
    fail("expected refresh and id token")
  }
  guard (@json.parse(id_token) catch { _ => Json::null() }) is Object(id_fields) &&
    id_fields.get("name") == Some(Json::string("Prefetched Alice")) else {
    fail("async account claims missing from ID Token")
  }
  match engine.prefetch_refresh_claims_async(refresh) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  let refreshed = engine.refresh(refresh, "demo-web").unwrap()
  engine.clear_account_claims_cache()
  guard refreshed is { "id_token": String(next_id_token), .. } else {
    fail("expected refreshed id token")
  }
  guard (@json.parse(next_id_token) catch { _ => Json::null() })
    is Object(next_fields) &&
    next_fields.get("name") == Some(Json::string("Prefetched Alice")) else {
    fail("async account claims missing from refreshed ID Token")
  }
  engine.clear_account_claims_cache()
}
