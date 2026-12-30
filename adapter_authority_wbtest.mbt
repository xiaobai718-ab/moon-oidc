///|
fn authority_engine(
  provider : Provider,
  now : Ref[Int64],
  prefix : String,
) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      prefix + "-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
fn authority_adapter_error(
  result : Result[Unit, String],
  context : String,
) -> Unit {
  match result {
    Ok(_) => ()
    Err(reason) => abort(context + ": " + reason)
  }
}

///|
async test "adapter authority: cross-engine code consumption and external code deletion" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let engine1 = authority_engine(provider, now, "e1")
  let code = issue_code(engine1)
  authority_adapter_error(
    engine1.mirror_authorization_code(code),
    "mirror code",
  )
  let codes = space.factory(() => now.val)(adapter_model_authorization_code)
  assert_true((codes.find)(code) is Ok(Some(_)))
  // A fresh engine sharing only the adapter consumes and redeems the code.
  let engine2 = authority_engine(provider, now, "e2")
  let ticket = match engine2.consume_code_adapter(code) {
    Ok(Some(ticket)) => ticket
    _ => fail("expected cross-engine ticket from adapter payload")
  }
  assert_eq(ticket.client_id, "demo-web")
  assert_eq(ticket.subject, "demo-user")
  match
    engine2.redeem(ticket, "demo-web", valid_request().redirect_uri, verifier) {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
  // The adapter's atomic consume also denies the original engine.
  assert_true(engine1.consume_code_adapter(code) is Ok(None))
  // External deletion hides a code that still exists in the local snapshot.
  let local_code = issue_code(engine1)
  authority_adapter_error(
    engine1.mirror_authorization_code(local_code),
    "mirror local code",
  )
  authority_adapter_error((codes.destroy)(local_code), "destroy code")
  assert_true(engine1.consume_code_adapter(local_code) is Ok(None))
  assert_true(engine1.consume(local_code) is None)
}

///|
async test "adapter authority: session touch follows adapter presence" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let engine1 = authority_engine(provider, now, "s1")
  let session = engine1.open_session("demo-user")
  authority_adapter_error(
    engine1.save_session_adapter(session.sid),
    "save session",
  )
  let sessions = space.factory(() => now.val)(adapter_model_session)
  // A fresh engine restores the session from the adapter record.
  let engine2 = authority_engine(provider, now, "s2")
  match engine2.touch_session_adapter(session.sid) {
    Ok(Some(touched)) => assert_eq(touched.uid, session.uid)
    _ => fail("expected cross-engine session touch")
  }
  assert_true(engine2.session(session.sid) is Some(_))
  // External deletion must not be resurrected by touch.
  authority_adapter_error((sessions.destroy)(session.sid), "destroy session")
  match engine1.touch_session_adapter(session.sid) {
    Ok(None) => ()
    _ => fail("expected missing adapter session to deny touch")
  }
  assert_true((sessions.find)(session.sid) is Ok(None))
  assert_true(engine1.session(session.sid) is None)
  // Single-client logout also refuses an externally deleted session.
  let second = engine1.open_session("demo-user")
  authority_adapter_error(
    engine1.save_session_adapter(second.sid),
    "save second session",
  )
  authority_adapter_error(
    (sessions.destroy)(second.sid),
    "destroy second session",
  )
  match engine1.logout_session_client_adapter(second.sid, "demo-web") {
    Ok(None) => ()
    _ => fail("expected logout to deny deleted session")
  }
  assert_true((sessions.find)(second.sid) is Ok(None))
  assert_true(engine1.session(second.sid) is None)
}

///|
async test "adapter authority: access token userinfo follows adapter presence" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let engine1 = authority_engine(provider, now, "t1")
  let code = issue_code(engine1)
  let tokens = match
    engine1.exchange(code, "demo-web", valid_request().redirect_uri, verifier) {
    Ok(tokens) => tokens
    Err(error) => fail(error.error_description)
  }
  authority_adapter_error(
    engine1.mirror_tokens_adapter(tokens),
    "mirror tokens",
  )
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected access token")
  }
  let access_adapter = space.factory(() => now.val)(adapter_model_access_token)
  assert_true((access_adapter.find)(access) is Ok(Some(_)))
  // A fresh engine validates the token through the AccessToken adapter.
  let engine2 = authority_engine(provider, now, "t2")
  let info = match engine2.userinfo_async(access) {
    Ok(info) => info
    Err(error) => fail(error.error_description)
  }
  guard info is Object(fields) else { fail("expected userinfo object") }
  assert_eq(fields.get("name"), Some(Json::string("Alice (test)")))
  // External deletion invalidates the local copy on the issuing engine too.
  authority_adapter_error((access_adapter.destroy)(access), "destroy access")
  assert_true(
    engine1.userinfo_async(access) is Err({ error: "invalid_token", .. }),
  )
  assert_true(
    engine2.userinfo_async(access) is Err({ error: "invalid_token", .. }),
  )
  assert_true(engine1.store.has(store_key("access", access)) is false)
}

///|
async test "adapter authority: refresh token adapter restores and denies on deletion" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let engine1 = authority_engine(provider, now, "r1")
  let first_code = issue_refreshable_code(engine1)
  let first = match
    engine1.exchange(
      first_code,
      "demo-web",
      valid_request().redirect_uri,
      verifier,
    ) {
    Ok(tokens) => tokens
    Err(error) => fail(error.error_description)
  }
  guard first is { "refresh_token": String(deleted_refresh), .. } else {
    fail("expected refresh token")
  }
  authority_adapter_error(
    engine1.mirror_tokens_adapter(first),
    "mirror first tokens",
  )
  let refresh_adapter = space.factory(() => now.val)(
    adapter_model_refresh_token,
  )
  // External deletion denies refresh and purges the local record.
  authority_adapter_error(
    (refresh_adapter.destroy)(deleted_refresh),
    "destroy refresh",
  )
  assert_true(engine1.check_refresh_adapter(deleted_refresh) is Ok(false))
  assert_true(
    engine1.refresh(deleted_refresh, "demo-web")
    is Err({ error: "invalid_grant", .. }),
  )
  assert_false(engine1.store.has(store_key("refresh", deleted_refresh)))
  // A fresh engine refreshes a token present only in the shared adapter.
  let second_code = issue_refreshable_code(engine1)
  let second = match
    engine1.exchange(
      second_code,
      "demo-web",
      valid_request().redirect_uri,
      verifier,
    ) {
    Ok(tokens) => tokens
    Err(error) => fail(error.error_description)
  }
  authority_adapter_error(
    engine1.mirror_tokens_adapter(second),
    "mirror second tokens",
  )
  guard second is { "refresh_token": String(refresh), .. } else {
    fail("expected second refresh token")
  }
  let engine2 = authority_engine(provider, now, "r2")
  assert_true(engine2.check_refresh_adapter(refresh) is Ok(true))
  match engine2.refresh(refresh, "demo-web") {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
}

///|
async test "adapter authority: PAR adapter restores across engines and denies on deletion" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let engine1 = authority_engine(provider, now, "p1")
  let pushed = match
    engine1.push_authorization_adapter(valid_request(), "demo-web") {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard pushed is { "request_uri": String(uri), .. } else {
    fail("expected request_uri")
  }
  let par_adapter = space.factory(() => now.val)(
    adapter_model_pushed_authorization_request,
  )
  let id = uri[par_prefix().length():].to_owned()
  // A fresh engine consumes the pushed request from the adapter payload.
  let engine2 = authority_engine(provider, now, "p2")
  match engine2.consume_pushed_authorization_adapter(uri, Some("demo-web")) {
    Ok(request) => assert_eq(request.client_id, "demo-web")
    Err(error) => fail(error.error_description)
  }
  assert_true(
    engine2.consume_pushed_authorization_adapter(uri, Some("demo-web"))
    is Err({ error: "invalid_request", .. }),
  )
  // A client mismatch refuses without consuming; the right client still can.
  let second = match
    engine1.push_authorization_adapter(valid_request(), "demo-web") {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard second is { "request_uri": String(second_uri), .. } else {
    fail("expected second request_uri")
  }
  assert_true(
    engine1.consume_pushed_authorization_adapter(second_uri, Some("other"))
    is Err({ error: "invalid_request", .. }),
  )
  match
    engine1.consume_pushed_authorization_adapter(second_uri, Some("demo-web")) {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
  // External deletion denies the local PAR record and purges it.
  let third = match
    engine1.push_authorization_adapter(valid_request(), "demo-web") {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard third is { "request_uri": String(third_uri), .. } else {
    fail("expected third request_uri")
  }
  let third_id = third_uri[par_prefix().length():].to_owned()
  authority_adapter_error(
    (par_adapter.destroy)(third_id),
    "destroy pushed request",
  )
  assert_true(
    engine1.consume_pushed_authorization_adapter(third_uri, Some("demo-web"))
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(engine1.store.has(store_key("par", third_id)) is false)
  let _ = id
}

///|
async test "adapter authority: device flow restores across engines and denies on deletion" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let engine1 = authority_engine(provider, now, "d1")
  let document = match
    engine1.device_authorize_adapter(
      "device-client",
      Some("openid profile offline_access"),
    ) {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard document
    is {
      "device_code": String(device_code),
      "user_code": String(user_code),
      ..
    } else {
    fail("expected device authorization document")
  }
  let device_adapter = space.factory(() => now.val)(adapter_model_device_code)
  // A fresh engine reads, approves and exchanges the device through the adapter.
  let engine2 = authority_engine(provider, now, "d2")
  match engine2.device_info_adapter(user_code) {
    Ok(Some(info)) => assert_eq(info.user_code, user_code)
    _ => fail("expected cross-engine device info")
  }
  match
    engine2.device_approve_adapter(user_code, "demo-user", 1000L, consent=true) {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
  match engine2.prefetch_device_claims_async(device_code) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  let tokens = match engine2.device_token(device_code, "device-client") {
    Ok(tokens) => tokens
    Err(error) => fail(error.error_description)
  }
  authority_adapter_error(
    engine2.finish_device_token_adapter(device_code, tokens),
    "finish device tokens",
  )
  // External deletion removes the local device record and denies approval/token.
  let second = match
    engine1.device_authorize_adapter("device-client", Some("openid profile")) {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard second
    is {
      "device_code": String(second_code),
      "user_code": String(second_user_code),
      ..
    } else {
    fail("expected second device document")
  }
  authority_adapter_error(
    (device_adapter.destroy)(second_code),
    "destroy device code",
  )
  assert_true(engine1.device_info_adapter(second_user_code) is Ok(None))
  assert_true(
    engine1.device_approve_adapter(
      second_user_code,
      "demo-user",
      1000L,
      consent=true,
    )
    is Err({ error: "expired_token", .. }),
  )
  match engine1.prefetch_device_claims_async(second_code) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_false(engine1.store.has(device_key(second_code)))
  assert_true(engine1.device_token(second_code, "device-client") is Err(_))
}

///|
async test "adapter authority: CIBA adapter restores approval across engines and denies on deletion" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let engine1 = authority_engine(provider, now, "c1")
  engine1.set_ciba_hooks(CibaHooks::new(trigger=Some((_, _) => Ok(()))))
  let document = match
    engine1.backchannel_authenticate_async(
      "demo-web",
      Some("openid profile offline_access"),
      login_hint=Some("alice"),
    ) {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard document is { "auth_req_id": String(auth_req_id), .. } else {
    fail("expected auth_req_id")
  }
  let ciba_adapter = space.factory(() => now.val)(
    adapter_model_backchannel_authentication_request,
  )
  // A fresh engine approves and exchanges the request through the adapter.
  let engine2 = authority_engine(provider, now, "c2")
  match
    engine2.ciba_approve_async(auth_req_id, "demo-user", 1000L, consent=true) {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
  match engine2.prefetch_ciba_claims_async(auth_req_id) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  let tokens = match engine2.ciba_token(auth_req_id, "demo-web") {
    Ok(tokens) => tokens
    Err(error) => fail(error.error_description)
  }
  authority_adapter_error(
    engine2.finish_ciba_token_adapter(auth_req_id, tokens),
    "finish CIBA tokens",
  )
  // External deletion denies approval and removes the local record.
  let second = match
    engine1.backchannel_authenticate_async(
      "demo-web",
      Some("openid profile"),
      login_hint=Some("alice"),
    ) {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard second is { "auth_req_id": String(second_id), .. } else {
    fail("expected second auth_req_id")
  }
  authority_adapter_error(
    (ciba_adapter.destroy)(second_id),
    "destroy CIBA request",
  )
  assert_true(
    engine1.ciba_approve_async(second_id, "demo-user", 1000L, consent=true)
    is Err({ error: "expired_token", .. }),
  )
  assert_false(engine1.store.has(ciba_key(second_id)))
  let third = match
    engine1.backchannel_authenticate_async(
      "demo-web",
      Some("openid profile"),
      login_hint=Some("alice"),
    ) {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard third is { "auth_req_id": String(third_id), .. } else {
    fail("expected third auth_req_id")
  }
  authority_adapter_error(
    (ciba_adapter.destroy)(third_id),
    "destroy third CIBA request",
  )
  match engine1.prefetch_ciba_claims_async(third_id) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_false(engine1.store.has(ciba_key(third_id)))
  assert_true(
    engine1.ciba_token(third_id, "demo-web")
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
async test "adapter authority: consent grant and client adapters hydrate and purge" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let factory = suspending_factory(space.factory(() => now.val))
  let provider = models_provider(now, factory)
  let engine1 = authority_engine(provider, now, "g1")
  let grant = match engine1.new_grant("demo-user", "demo-web") {
    Ok(grant) => grant
    Err(error) => fail(error.error_description)
  }
  let grant_id = match engine1.save_grant_adapter(grant) {
    Ok(id) => id
    Err(error) => fail(error.error_description)
  }
  let grant_adapter = space.factory(() => now.val)(adapter_model_grant)
  let engine2 = authority_engine(provider, now, "g2")
  match engine2.consent_grant_adapter(grant_id) {
    Ok(Some(found)) => assert_eq(found.id, grant_id)
    _ => fail("expected cross-engine consent grant")
  }
  assert_true(engine2.consent_grant(grant_id) is Some(_))
  authority_adapter_error((grant_adapter.destroy)(grant_id), "destroy grant")
  match engine1.consent_grant_adapter(grant_id) {
    Ok(None) => ()
    _ => fail("expected external grant deletion to deny lookup")
  }
  assert_true(engine1.consent_grant(grant_id) is None)
  // Dynamic client mirrored through the Client adapter.
  let json : Json = {
    "redirect_uris": Json::array([Json::string("https://rp.example/cb")]),
    "token_endpoint_auth_method": Json::string("none"),
  }
  let parsed = match
    parse_client_registration(
      json,
      "dyn-auth",
      None,
      None,
      features=provider.features(),
      enabled_jwa=provider.enabled_jwa(),
      mtls_enabled=false,
      certificate_bound_access_tokens=false,
      client_defaults=provider.client_defaults(),
    ) {
    Ok(parsed) => parsed
    Err(reason) => fail(reason)
  }
  match
    provider.register_dynamic_client(
      { client: parsed.client, metadata: parsed.metadata, },
      hash_password("rat-auth", @utf8.encode("12345678"), iterations=10_000),
      policies=[],
    ) {
    Ok(_) => ()
    Err(error) => fail(error.message())
  }
  match mirror_dynamic_client_adapter(provider, "dyn-auth", Some("rat-auth")) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  let client_adapter = space.factory(() => now.val)(adapter_model_client)
  let provider2 = models_provider(now, factory)
  assert_true(provider2.client("dyn-auth") is None)
  match authority_dynamic_client_async(provider2, "dyn-auth") {
    Ok(true) => ()
    _ => fail("expected cross-provider dynamic client hydration")
  }
  assert_true(provider2.client("dyn-auth") is Some(_))
  authority_adapter_error(
    (client_adapter.destroy)("dyn-auth"),
    "destroy dynamic client",
  )
  match authority_dynamic_client_async(provider, "dyn-auth") {
    Ok(false) => ()
    _ => fail("expected external client deletion to deny lookup")
  }
  assert_true(provider.client("dyn-auth") is None)
  // Initial access token adapter hydrates a fresh engine and denies on delete.
  let token = match
    engine1.save_initial_access_token_async(policies=Some(["empty-policy"])) {
    Ok(token) => token
    Err(reason) => fail(reason)
  }
  let iat_adapter = space.factory(() => now.val)(
    adapter_model_initial_access_token,
  )
  assert_true(
    engine2.find_initial_access_token_async(token.token) is Ok(Some(_)),
  )
  authority_adapter_error(
    (iat_adapter.destroy)(token.token),
    "destroy initial access token",
  )
  assert_true(engine1.find_initial_access_token_async(token.token) is Ok(None))
  assert_false(engine1.store.has(store_key("initial_access", token.token)))
}

///|
async test "CIBA resolves accounts through an async-only account store and propagates errors" {
  let now = Ref(1000L)
  let alice : Account = {
    subject: "demo-user",
    username: "alice",
    password_hash: "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$not-a-real-key",
    name: Some("Async Alice"),
    email: Some("async@example.test"),
    email_verified: true,
  }
  let accounts : AsyncAccountAdapter = {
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
    claims_context: None,
  }
  let store = AccountStore::from_async_adapter(accounts)
  let provider = Provider::new(
    "https://id.example.com",
    [ciba_client()],
    ciba_delivery_modes=["poll"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=store,
    clock=() => now.val,
    random=() => {
      count.val += 1
      "async-ciba-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  engine.set_ciba_hooks(
    CibaHooks::new(
      resolve_hint=Some((_, _, _) => Ok(Some("demo-user"))),
      trigger=Some((_, _) => Ok(())),
    ),
  )
  let document = match
    engine.backchannel_authenticate_async(
      "demo-web",
      Some("openid profile"),
      login_hint=Some("alice"),
    ) {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard document is { "auth_req_id": String(auth_req_id), .. } else {
    fail("expected auth_req_id")
  }
  match
    engine.ciba_approve_async(auth_req_id, "demo-user", 1000L, consent=true) {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
  match engine.prefetch_ciba_claims_async(auth_req_id) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  match engine.ciba_token(auth_req_id, "demo-web") {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
  // Default hint resolution also uses the async account lookup.
  let second = AuthorizationServer::new(
    provider,
    accounts=store,
    clock=() => now.val,
    random=() => "async-ciba-default",
    sign=claims => claims.stringify(),
  )
  second.set_ciba_hooks(CibaHooks::new(trigger=Some((_, _) => Ok(()))))
  assert_true(
    second.backchannel_authenticate_async(
      "demo-web",
      Some("openid"),
      login_hint=Some("demo-user"),
    )
    is Ok(_),
  )
  // Account adapter failures surface as server_error.
  let failing : AsyncAccountAdapter = {
    find_account: async fn(_) {
      @async.sleep(1)
      Err("backend down")
    },
    authenticate: async fn(_, _) {
      @async.sleep(1)
      Err("backend down")
    },
    claims: async fn(_) {
      @async.sleep(1)
      Err("backend down")
    },
    count: async fn() {
      @async.sleep(1)
      Err("backend down")
    },
    claims_context: None,
  }
  let broken_provider = Provider::new(
    "https://id.example.com",
    [ciba_client()],
    ciba_delivery_modes=["poll"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let broken = AuthorizationServer::new(
    broken_provider,
    accounts=AccountStore::from_async_adapter(failing),
    clock=() => now.val,
    random=() => "async-ciba-failing",
    sign=claims => claims.stringify(),
  )
  broken.set_ciba_hooks(
    CibaHooks::new(
      resolve_hint=Some((_, _, _) => Ok(Some("demo-user"))),
      trigger=Some((_, _) => Ok(())),
    ),
  )
  assert_true(
    broken.backchannel_authenticate_async(
      "demo-web",
      Some("openid"),
      login_hint=Some("alice"),
    )
    is Err({ error: "server_error", .. }),
  )
}
