///|
/// S65: acr_values/default_acr_values request handling, session acr/amr,
/// interactionResult/interactionFinished merging, additional lifecycle events,
/// and the expanded client metadata surface.

///|
fn s65_code(
  engine : AuthorizationServer,
  request : AuthorizationRequest,
  sid : String,
) -> String raise {
  let outcome = engine.authorize(request, "browser", Some(sid)).unwrap()
  let response = match outcome {
    NeedsLogin(id) =>
      engine
      .login(
        id,
        "browser",
        Some("demo-user"),
        consent=true,
        session_id=Some(sid),
      )
      .unwrap()
    NeedsConsent(id) => engine.approve(id, "browser", consent=true).unwrap()
    CodeIssued(response) => response
    _ => fail("unexpected authorization outcome")
  }
  match response.parameter("code") {
    Some(code) => code
    None => fail("expected an authorization code")
  }
}

///|
fn s65_id_token_claims(tokens : Json) -> Map[String, Json] raise {
  let token = match tokens {
    { "id_token": String(value), .. } => value
    _ => fail("expected an ID token")
  }
  let parsed = @json.parse(token) catch { _ => fail("ID token is not JSON") }
  match parsed {
    Object(fields) => fields
    _ => fail("ID token claims must be an object")
  }
}

///|
test "acr_values and default_acr_values select the released acr claim" {
  let issuer = "https://id.example.com"
  let provider = Provider::new(
    issuer,
    [demo_client()],
    acr_values=["urn:mace:silver", "urn:mace:bronze"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s65-acr-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let session = engine.open_session("demo-user", acr=Some("urn:mace:bronze"), amr=[
    "pwd",
  ])
  let request = {
    ..valid_request(),
    acr_values: Some("urn:mace:bronze urn:mace:gold"),
  }
  let code = s65_code(engine, request, session.sid)
  let tokens = engine
    .exchange(code, "demo-web", request.redirect_uri, verifier)
    .unwrap()
  let claims = s65_id_token_claims(tokens)
  assert_eq(claims.get("acr"), Some(Json::string("urn:mace:bronze")))
  assert_true(
    match claims.get("amr") {
      Some(Array(items)) =>
        items.length() == 1 && items[0] == Json::string("pwd")
      _ => false
    },
  )
  // A session ACR outside the requested values is omitted when the request is
  // not essential, and the request still succeeds.
  let mismatch = { ..valid_request(), acr_values: Some("urn:mace:gold"), }
  let mismatch_code = s65_code(engine, mismatch, session.sid)
  let mismatch_tokens = engine
    .exchange(mismatch_code, "demo-web", mismatch.redirect_uri, verifier)
    .unwrap()
  let mismatch_claims = s65_id_token_claims(mismatch_tokens)
  assert_eq(mismatch_claims.get("acr"), None)
  // Essential ACR mismatch requires a login interaction even with a session.
  let essential = {
    ..valid_request(),
    claims: Some(
      "{\"id_token\":{\"acr\":{\"essential\":true,\"value\":\"urn:mace:gold\"}}}",
    ),
  }
  let outcome = engine
    .authorize(essential, "browser", Some(session.sid))
    .unwrap()
  assert_true(outcome is NeedsLogin(_))

  // default_acr_values fills in when the request does not name acr_values.
  let default_client = {
    ..demo_client(),
    default_acr_values: ["urn:mace:silver"],
  }
  let default_provider = Provider::new(
    issuer,
    [default_client],
    acr_values=["urn:mace:silver"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let default_count = Ref(0)
  let default_engine = AuthorizationServer::new(
    default_provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      default_count.val += 1
      "s65-default-" + default_count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let default_session = default_engine.open_session(
    "demo-user",
    acr=Some("urn:mace:silver"),
  )
  let default_request = valid_request()
  let default_code = s65_code(
    default_engine,
    default_request,
    default_session.sid,
  )
  let default_tokens = default_engine
    .exchange(default_code, "demo-web", default_request.redirect_uri, verifier)
    .unwrap()
  let default_claims = s65_id_token_claims(default_tokens)
  assert_eq(default_claims.get("acr"), Some(Json::string("urn:mace:silver")))
}

///|
test "interactionResult merges submissions and interactionFinished completes" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s65-int-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let id = engine.begin(refresh_request(), "browser").unwrap()
  let return_to = engine
    .interaction_result(
      id,
      "browser",
      InteractionResult::new(
        subject=Some("demo-user"),
        acr=Some("urn:example:acr"),
      ),
    )
    .unwrap()
  assert_true(return_to.has_suffix("/auth/" + id))
  let details = engine.interaction_details(id, "browser").unwrap()
  match details.result {
    Some(result) => {
      assert_eq(result.subject, Some("demo-user"))
      assert_eq(result.acr, Some("urn:example:acr"))
    }
    None => fail("expected a saved interaction result")
  }
  // A later partial submission merges with the previous one.
  ignore(
    engine
    .interaction_result(
      id,
      "browser",
      InteractionResult::new(consent=Some(true), amr=["pwd"]),
    )
    .unwrap(),
  )
  let merged = match engine.interaction_details(id, "browser").unwrap().result {
    Some(result) => result
    None => fail("expected a merged interaction result")
  }
  assert_eq(merged.subject, Some("demo-user"))
  assert_eq(merged.consent, Some(true))
  assert_eq(merged.acr, Some("urn:example:acr"))
  assert_eq(merged.amr, ["pwd"])
  let session = engine.open_session("demo-user")
  let response = engine
    .interaction_finished(
      id,
      "browser",
      InteractionResult::new(),
      session_id=Some(session.sid),
    )
    .unwrap()
  assert_true(response.parameter("code") is Some(_))
  assert_true(engine.interaction_details(id, "browser") is Err(_))

  // An error submission replaces the previous result instead of merging.
  let failed_id = engine.begin(valid_request(), "browser").unwrap()
  ignore(
    engine
    .interaction_result(
      failed_id,
      "browser",
      InteractionResult::new(subject=Some("demo-user")),
    )
    .unwrap(),
  )
  let denied = engine
    .interaction_finished(
      failed_id,
      "browser",
      InteractionResult::new(
        error=Some("access_denied"),
        error_description=Some("End-User aborted interaction"),
      ),
    )
    .unwrap()
  assert_eq(denied.parameter("error"), Some("access_denied"))
}

///|
test "lifecycle events cover authorization, interaction saved and grants" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let seen : Array[String] = []
  ignore(
    provider
    .on("authorization.accepted", _ => seen.push("authorization.accepted"))
    .on("authorization.success", _ => seen.push("authorization.success"))
    .on("interaction.saved", _ => seen.push("interaction.saved"))
    .on("grant.saved", _ => seen.push("grant.saved"))
    .on("grant.destroyed", _ => seen.push("grant.destroyed")),
  )
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s65-event-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let session = engine.open_session("demo-user")
  let request = refresh_request()
  let code = s65_code(engine, request, session.sid)
  let tokens = engine
    .exchange(code, "demo-web", request.redirect_uri, verifier)
    .unwrap()
  guard tokens is { "refresh_token": String(refresh), .. } else {
    fail("expected tokens")
  }
  let entity = engine.find_refresh_token(refresh).unwrap()
  assert_true(engine.revoke_grant(entity.family))
  assert_true(seen.contains("authorization.accepted"))
  assert_true(seen.contains("authorization.success"))
  assert_true(seen.contains("interaction.saved"))
  assert_true(seen.contains("grant.saved"))
  assert_true(seen.contains("grant.destroyed"))
}

///|
test "opaque access tokens report access_token.saved" {
  let client = {
    ..demo_client(),
    // Upstream gates client_credentials on grant_types alone.
    grant_types: ["authorization_code", "refresh_token", "client_credentials"],
    auth_method: client_auth_basic,
    secret_hash: Some(
      hash_password("client-secret", b"0123456789abcdef", iterations=10_000),
    ),
    jwks: [],
  }
  let formats = Formats::new(
    access_token=Some("opaque"),
    bits_of_opaque_randomness=Some(384),
  ).unwrap()
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    formats~,
    features=Features::all_enabled(),
  ).unwrap()
  let saved = Ref(0)
  let issued = Ref(0)
  ignore(
    provider
    .on("access_token.saved", _ => saved.val += 1)
    .on("access_token.issued", _ => issued.val += 1),
  )
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s65-opaque-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  ignore(
    engine
    .client_credentials(
      "demo-web",
      Some("openid profile"),
      client_secret=Some("client-secret"),
    )
    .unwrap(),
  )
  assert_eq(saved.val, 1)
  assert_eq(issued.val, 0)
}

///|
test "client metadata fields are parsed validated and enforced" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "clients": [
    #|   {"client_id": "app", "token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|    "scopes": ["openid", "profile"], "application_type": "native",
    #|    "client_name": "My App", "grant_types": ["authorization_code"],
    #|    "response_modes": ["query"], "default_max_age": 3600}
    #| ], "users": []}
  let provider = match load_config(json, None) {
    Ok(config) => config.provider()
    Err(error) => fail(error.message())
  }
  let client = provider.client("app").unwrap()
  assert_eq(client.application_type, "native")
  assert_eq(client.client_name, Some("My App"))
  assert_eq(client.grant_types, ["authorization_code"])
  assert_eq(client.response_modes, ["query"])
  assert_eq(client.default_max_age, Some(3600L))
  assert_true(Client::find(provider, "app") is Some(_))
  assert_true(Provider::find_client(provider, "app") is Some(_))
  assert_true(provider.validate_client(client) is Ok(_))
  assert_true(
    provider.validate_client({ ..client, application_type: "native2", })
    is Err(_),
  )
  // default_max_age fills the request max_age.
  let validated = provider
    .validate_authorization({ ..valid_request(), client_id: "app", })
    .unwrap()
  assert_eq(validated.max_age, Some(3600L))
  // A response mode the client did not register is refused.
  let forbidden_mode = provider.validate_authorization({
    ..valid_request(),
    client_id: "app",
    response_mode: Some("fragment"),
  })
  assert_true(forbidden_mode is Err({ error: "invalid_request", .. }))
  // ClientDefaults.grant_types merges into a static client with no grant_types.
  let defaults_json =
    #|{"issuer": "https://id.example.com",
    #| "clientDefaults": {"grant_types": ["authorization_code", "refresh_token"]},
    #| "clients": [
    #|   {"client_id": "merged", "token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|    "scopes": ["openid"]}
    #| ], "users": []}
  let merged_provider = load_config(defaults_json, None).unwrap().provider()
  assert_eq(merged_provider.client("merged").unwrap().grant_types, [
    "authorization_code", "refresh_token",
  ])
  // Invalid metadata is refused.
  let bad_type =
    #|{"issuer": "https://id.example.com",
    #| "clients": [{"client_id": "bad", "redirect_uris": ["http://127.0.0.1:8080/cb"],
    #|   "scopes": ["openid"], "application_type": "spa"}], "users": []}
  assert_true(load_config(bad_type, None) is Err(InvalidConfig(_)))
  let bad_age =
    #|{"issuer": "https://id.example.com",
    #| "clients": [{"client_id": "bad", "redirect_uris": ["http://127.0.0.1:8080/cb"],
    #|   "scopes": ["openid"], "default_max_age": -1}], "users": []}
  assert_true(load_config(bad_age, None) is Err(InvalidConfig(_)))
  // The registration parser models and echoes the same metadata.
  let registration : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "scope": "openid",
    "token_endpoint_auth_method": "none",
    "application_type": "native",
    "client_name": "Registered App",
    "response_modes": ["query"],
    "default_max_age": 120,
  }
  let parsed = parse_client_registration(
    registration,
    "registered",
    None,
    None,
    source=ClientMetadataSource::Registration,
  ).unwrap()
  assert_eq(parsed.client.application_type, "native")
  assert_eq(parsed.client.client_name, Some("Registered App"))
  assert_eq(parsed.client.response_modes, ["query"])
  assert_eq(parsed.client.default_max_age, Some(120L))
  guard parsed.metadata
    is {
      "application_type": String("native"),
      "client_name": String("Registered App"),
      "default_max_age": Number(age, ..),
      ..
    } else {
    fail("registration metadata lost new fields")
  }
  assert_eq(age.to_int64(), 120L)
  let bad_registration : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "scope": "openid",
    "token_endpoint_auth_method": "none",
    "default_max_age": -5,
  }
  assert_true(
    parse_client_registration(
      bad_registration,
      "bad-age",
      None,
      None,
      source=ClientMetadataSource::Registration,
    )
    is Err(_),
  )
}
