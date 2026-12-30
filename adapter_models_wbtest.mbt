///|
fn models_json_field(json : Json, name : String) -> Json? {
  match json {
    Object(fields) => fields.get(name)
    _ => None
  }
}

///|
fn models_provider(
  now : Ref[Int64],
  factory : AdapterFactory,
  session_bound~ : Bool = false,
) -> Provider {
  let _ = now
  let features = match
    Features::new(
      base=Features::all_enabled(),
      registration=Some(true),
      registration_management=Some(true),
      registration_initial_access_token=Some(
        RegistrationInitialAccessAdapterBacked,
      ),
      registration_policies=Some(["empty-policy"]),
    ) {
    Ok(features) => features
    Err(reason) => abort(reason)
  }
  let device_client = {
    ..demo_client(),
    client_id: "device-client",
    redirect_uris: ["http://127.0.0.1:8082/callback"],
    grant_types: ["authorization_code", "device_code", "refresh_token"],
  }
  match
    Provider::new(
      "https://id.example.com",
      [ciba_client(), device_client],
      features~,
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
      session_bound_tokens=session_bound,
      registration_policies=[{ name: "empty-policy", apply: (_, _) => Ok(()), }],
      adapter_factory=Some(factory),
    ) {
    Ok(provider) => provider
    Err(error) => abort(error.message())
  }
}

///|
fn models_engine(provider : Provider, now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "models-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
async test "device and CIBA adapter flows use userCode lookup, consume and mirror tokens" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let engine = models_engine(provider, now)
  // Device flow.
  let document = match
    engine.device_authorize_adapter(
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
  assert_true((device_adapter.find)(device_code) is Ok(Some(_)))
  assert_true((device_adapter.find_by_user_code)(user_code) is Ok(Some(_)))
  match engine.device_info_adapter(user_code) {
    Ok(Some(info)) => assert_eq(info.user_code, user_code)
    _ => fail("expected device info through findByUserCode adapter")
  }
  match
    engine.device_approve_adapter(user_code, "demo-user", 1000L, consent=true) {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
  match (device_adapter.find)(device_code) {
    Ok(Some(payload)) =>
      assert_eq(
        models_json_field(payload, "status"),
        Some(Json::string("approved")),
      )
    _ => fail("approved device payload missing")
  }
  let tokens = match engine.device_token(device_code, "device-client") {
    Ok(tokens) => tokens
    Err(error) => fail(error.error_description)
  }
  match engine.finish_device_token_adapter(device_code, tokens) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_true((device_adapter.find)(device_code) is Ok(None))
  guard tokens
    is {
      "access_token": String(device_access),
      "refresh_token": String(device_refresh),
      ..
    } else {
    fail("expected device tokens")
  }
  let access_adapter = space.factory(() => now.val)(adapter_model_access_token)
  let refresh_adapter = space.factory(() => now.val)(
    adapter_model_refresh_token,
  )
  assert_true((access_adapter.find)(device_access) is Ok(Some(_)))
  assert_true((refresh_adapter.find)(device_refresh) is Ok(Some(_)))

  // CIBA flow with adapter mirror on start/approve and consume on token issue.
  engine.set_ciba_hooks(CibaHooks::new(trigger=Some((_, _) => Ok(()))))
  let ciba_document = match
    engine.backchannel_authenticate_async(
      "demo-web",
      Some("openid profile offline_access"),
      login_hint=Some("alice"),
    ) {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard ciba_document is { "auth_req_id": String(auth_req_id), .. } else {
    fail("expected auth_req_id")
  }
  let ciba_adapter = space.factory(() => now.val)(
    adapter_model_backchannel_authentication_request,
  )
  assert_true((ciba_adapter.find)(auth_req_id) is Ok(Some(_)))
  match
    engine.ciba_approve_async(auth_req_id, "demo-user", 1000L, consent=true) {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
  match (ciba_adapter.find)(auth_req_id) {
    Ok(Some(payload)) =>
      assert_eq(
        models_json_field(payload, "status"),
        Some(Json::string("approved")),
      )
    _ => fail("approved CIBA payload missing")
  }
  let ciba_tokens = match engine.ciba_token(auth_req_id, "demo-web") {
    Ok(tokens) => tokens
    Err(error) => fail(error.error_description)
  }
  match engine.finish_ciba_token_adapter(auth_req_id, ciba_tokens) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_true((ciba_adapter.find)(auth_req_id) is Ok(None))
  guard ciba_tokens
    is {
      "access_token": String(ciba_access),
      "refresh_token": String(ciba_refresh),
      ..
    } else {
    fail("expected CIBA tokens")
  }
  assert_true((access_adapter.find)(ciba_access) is Ok(Some(_)))
  assert_true((refresh_adapter.find)(ciba_refresh) is Ok(Some(_)))
}

///|
async test "PAR, interaction and initial access token adapter bridges persist and consume once" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let engine = models_engine(provider, now)
  // PAR store + one-time consume.
  let pushed = match
    engine.push_authorization_adapter(valid_request(), "demo-web") {
    Ok(document) => document
    Err(error) => fail(error.error_description)
  }
  guard pushed is { "request_uri": String(request_uri), .. } else {
    fail("expected request_uri")
  }
  let par_adapter = space.factory(() => now.val)(
    adapter_model_pushed_authorization_request,
  )
  let id = request_uri[par_prefix().length():].to_owned()
  assert_true((par_adapter.find)(id) is Ok(Some(_)))
  match
    engine.consume_pushed_authorization_adapter(request_uri, Some("demo-web")) {
    Ok(request) => assert_eq(request.client_id, "demo-web")
    Err(error) => fail(error.error_description)
  }
  assert_true((par_adapter.find)(id) is Ok(None))
  match
    engine.consume_pushed_authorization_adapter(request_uri, Some("demo-web")) {
    Err(error) => assert_eq(error.error, "invalid_request")
    Ok(_) => fail("PAR must be single-use")
  }
  // Interaction save and removal mirrored.
  let interaction_id = match engine.begin(valid_request(), "browser") {
    Ok(id) => id
    Err(error) => fail(error.error_description)
  }
  match engine.mirror_interaction(interaction_id) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  let interaction_adapter = space.factory(() => now.val)(
    adapter_model_interaction,
  )
  assert_true((interaction_adapter.find)(interaction_id) is Ok(Some(_)))
  match engine.abort_interaction(interaction_id, "browser") {
    Ok(_) => ()
    Err(error) => fail(error.error_description)
  }
  match engine.mirror_interaction(interaction_id) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_true((interaction_adapter.find)(interaction_id) is Ok(None))
  // Initial access token async save/find/destroy.
  let token = match
    engine.save_initial_access_token_async(
      policies=Some(["empty-policy"]),
      ttl=Some(60L),
    ) {
    Ok(token) => token
    Err(reason) => fail(reason)
  }
  let iat_adapter = space.factory(() => now.val)(
    adapter_model_initial_access_token,
  )
  assert_true((iat_adapter.find)(token.token) is Ok(Some(_)))
  match engine.find_initial_access_token_async(token.token) {
    Ok(Some(found)) => assert_eq(found.token, token.token)
    _ => fail("expected initial access token through adapter")
  }
  match engine.destroy_initial_access_token_async(token.token) {
    Ok(true) => ()
    _ => fail("expected initial access token destroy")
  }
  assert_true((iat_adapter.find)(token.token) is Ok(None))
  assert_true(engine.find_initial_access_token_async(token.token) is Ok(None))
}

///|
async test "session close and single-client logout use adapter indexes and revokeByGrantId" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
    session_bound=true,
  )
  let engine = models_engine(provider, now)
  let session_adapter = space.factory(() => now.val)(adapter_model_session)
  let access_adapter = space.factory(() => now.val)(adapter_model_access_token)
  let refresh_adapter = space.factory(() => now.val)(
    adapter_model_refresh_token,
  )
  let session = engine.open_session("demo-user")
  match engine.save_session_adapter(session.sid) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_true((session_adapter.find)(session.sid) is Ok(Some(_)))
  ignore(
    engine.ensure_session_authorization(
      session.sid,
      "demo-web",
      grant_id=Some("grant-a"),
    ),
  )
  (access_adapter.upsert)(
    "token-a",
    { "jti": Json::string("token-a"), "grantId": Json::string("grant-a") },
    Some(60),
  )
  |> ignore
  match engine.close_session_adapter(session.sid) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_true((session_adapter.find)(session.sid) is Ok(None))
  assert_true((access_adapter.find)("token-a") is Ok(None))

  let second = engine.open_session("demo-user")
  match engine.save_session_adapter(second.sid) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  ignore(
    engine.ensure_session_authorization(
      second.sid,
      "demo-web",
      grant_id=Some("grant-b"),
    ),
  )
  (refresh_adapter.upsert)(
    "refresh-b",
    { "jti": Json::string("refresh-b"), "grantId": Json::string("grant-b") },
    Some(60),
  )
  |> ignore
  match engine.logout_session_client_adapter(second.sid, "demo-web") {
    Ok(Some(rotated)) => {
      assert_true(rotated.sid != second.sid)
      assert_true((session_adapter.find)(second.sid) is Ok(None))
      assert_true((session_adapter.find)(rotated.sid) is Ok(Some(_)))
    }
    _ => fail("expected single-client logout adapter rotation")
  }
  assert_true((refresh_adapter.find)("refresh-b") is Ok(None))
}

///|
async test "dynamic registration client and registration access token mirror through adapters" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let json : Json = {
    "redirect_uris": Json::array([Json::string("https://rp.example/cb")]),
    "token_endpoint_auth_method": Json::string("none"),
  }
  let parsed = match
    parse_client_registration(
      json,
      "dyn-1",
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
      hash_password("rat-value", @utf8.encode("12345678"), iterations=10_000),
      policies=[],
    ) {
    Ok(_) => ()
    Err(error) => fail(error.message())
  }
  match mirror_dynamic_client_adapter(provider, "dyn-1", Some("rat-value")) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  let client_adapter = space.factory(() => now.val)(adapter_model_client)
  let rat_adapter = space.factory(() => now.val)(
    adapter_model_registration_access_token,
  )
  assert_true((client_adapter.find)("dyn-1") is Ok(Some(_)))
  assert_true((rat_adapter.find)("rat-value") is Ok(Some(_)))
  assert_true(
    registration_rat_adapter_verify(provider, "dyn-1", "rat-value") is Ok(true),
  )
  assert_true(
    registration_rat_adapter_verify(provider, "other", "rat-value") is Ok(false),
  )
  match destroy_dynamic_client_adapter(provider, "dyn-1", Some("rat-value")) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_true((client_adapter.find)("dyn-1") is Ok(None))
  assert_true((rat_adapter.find)("rat-value") is Ok(None))
}

///|
async test "consent grant adapter save and revokeByGrantId path" {
  let now = Ref(1000L)
  let space = AdapterSpace::new()
  let provider = models_provider(
    now,
    suspending_factory(space.factory(() => now.val)),
  )
  let engine = models_engine(provider, now)
  let grant = match engine.new_grant("demo-user", "demo-web") {
    Ok(grant) => grant
    Err(error) => fail(error.error_description)
  }
  let id = match engine.save_grant_adapter(grant) {
    Ok(id) => id
    Err(error) => fail(error.error_description)
  }
  let grant_adapter = space.factory(() => now.val)(adapter_model_grant)
  assert_true((grant_adapter.find)(id) is Ok(Some(_)))
  match engine.revoke_grant_adapter(id) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  assert_true((grant_adapter.find)(id) is Ok(None))
}
