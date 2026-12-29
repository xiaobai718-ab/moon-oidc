///|
test "nested interaction submissions replace whole blocks and preserve other blocks" {
  let engine = test_engine(Ref(1000L))
  let id = engine.begin(valid_request(), "browser").unwrap()
  ignore(
    engine
    .interaction_result(
      id,
      "browser",
      InteractionResult::oidc(
        login=Some(
          InteractionLogin::new("demo-user", acr=Some("old-acr"), amr=["pwd"]),
        ),
        consent=Some(InteractionConsent::new(grant_id=Some("saved-grant"))),
      ),
    )
    .unwrap(),
  )
  ignore(
    engine
    .interaction_result(
      id,
      "browser",
      InteractionResult::oidc(
        login=Some(
          InteractionLogin::new("demo-user-2", remember=false, ts=Some(900L)),
        ),
      ),
    )
    .unwrap(),
  )
  let result = engine.interaction_details(id, "browser").unwrap().result.unwrap()
  let login = result.login.unwrap()
  assert_eq(login.account_id, "demo-user-2")
  assert_eq(login.acr, None)
  assert_eq(login.amr, [])
  assert_eq(result.consent_result.unwrap().grant_id, Some("saved-grant"))
  ignore(
    engine
    .interaction_result(
      id,
      "browser",
      InteractionResult::oidc(
        error=Some("access_denied"),
        error_description=Some("User cancelled"),
      ),
    )
    .unwrap(),
  )
  let failed = engine.interaction_details(id, "browser").unwrap().result.unwrap()
  assert_true(failed.login is None && failed.consent_result is None)
  let response = engine
    .interaction_finished(id, "browser", InteractionResult::oidc())
    .unwrap()
  assert_eq(response.parameter("error_description"), Some("User cancelled"))
}

///|
test "nested login creates a transient session and preserves the supplied authentication time" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let request = { ..valid_request(), max_age: Some(200L), }
  let id = engine.begin(request, "browser").unwrap()
  let completed = engine
    .interaction_finished_with_session(
      id,
      "browser",
      InteractionResult::oidc(
        login=Some(
          InteractionLogin::new(
            "demo-user",
            remember=false,
            ts=Some(900L),
            acr=Some("urn:test:acr"),
            amr=["pwd"],
          ),
        ),
      ),
    )
    .unwrap()
  let session = completed.session.unwrap()
  assert_true(session.transient)
  assert_eq(session.auth_time, 900L)
  let tokens = engine
    .exchange(
      completed.response.parameter("code").unwrap(),
      "demo-web",
      request.redirect_uri,
      verifier,
    )
    .unwrap()
  guard tokens is { "id_token": String(id_token), .. } else { fail("id token") }
  assert_true(
    @json.parse(id_token)
    is { "auth_time": Number(900, ..), "amr": Array([String("pwd")]), .. },
  )
  let restored = test_engine(now)
  restored.restore(engine.snapshot()).unwrap()
  assert_true(restored.session(session.sid).unwrap().transient)
  assert_eq(restored.session(session.sid).unwrap().auth_time, 900L)
}

///|
test "Grant tracks granted and rejected OIDC and resource permissions without rejecting mandatory claims" {
  let engine = test_engine(Ref(1000L))
  let grant = engine.new_grant("demo-user", "demo-web").unwrap()
  grant.add_oidc_scope("openid profile email profile")
  grant.reject_oidc_scope("openid email")
  grant.add_oidc_claims(["sub", "email", "name", "acr"])
  grant.reject_oidc_claims(["sub", "email", "acr"])
  grant.add_resource_scope("https://api.example.com", "read write read")
  grant.reject_resource_scope("https://api.example.com", "write")
  grant.add_rar({ "type": "payment" })
  engine.save_grant(grant).unwrap() |> ignore
  let loaded = engine.consent_grant(grant.id).unwrap()
  assert_eq(loaded.oidc_scopes(), ["openid", "profile"])
  assert_eq(loaded.oidc_claims(), ["sub", "name", "acr"])
  assert_eq(loaded.resource_scopes("https://api.example.com"), ["read"])
  assert_eq(
    loaded.resource_scopes_filtered("https://api.example.com", ["write"]),
    [],
  )
  assert_eq(loaded.authorization_details(), [{ "type": "payment" }])
  loaded.add_oidc_scope("offline_access")
  assert_true(
    !engine
    .consent_grant(grant.id)
    .unwrap()
    .oidc_scopes()
    .contains("offline_access"),
  )
  assert_eq(engine.find_grant(grant.id).unwrap().scopes, ["openid", "profile"])
}

///|
test "consent grant participates in PKCE issuance claims persistence and cascading revocation" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let grant = engine.new_grant("demo-user", "demo-web").unwrap()
  grant.add_oidc_scope("openid email offline_access")
  grant.add_oidc_claims(["email"])
  grant.reject_oidc_claims(["email"])
  engine.save_grant(grant).unwrap() |> ignore
  let request = {
    ..refresh_request(),
    scope: "openid profile email offline_access",
  }
  let id = engine.begin(request, "browser").unwrap()
  let completed = engine
    .interaction_finished_with_session(
      id,
      "browser",
      InteractionResult::oidc(
        login=Some(InteractionLogin::new("demo-user")),
        consent=Some(InteractionConsent::new(grant_id=Some(grant.id))),
      ),
    )
    .unwrap()
  let code = completed.response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", request.redirect_uri, verifier)
    .unwrap()
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("tokens")
  }
  assert_eq(engine.find_refresh_token(refresh).unwrap().family, grant.id)
  assert_eq(engine.find_access_token(access).unwrap().scopes, [
    "openid", "email", "offline_access",
  ])
  assert_true(
    engine.userinfo(access).unwrap() is { "sub": String("demo-user"), .. },
  )
  guard engine.userinfo(access).unwrap() is Object(info) else {
    fail("userinfo")
  }
  assert_eq(info.get("email"), None)
  let rotated = engine.refresh(refresh, "demo-web").unwrap()
  guard rotated
    is {
      "access_token": String(next_access),
      "refresh_token": String(next_refresh),
      ..
    } else {
    fail("rotated")
  }
  let restored = test_engine(now)
  restored.restore(engine.snapshot()).unwrap()
  assert_true(restored.userinfo(next_access) is Ok(_))
  assert_true(restored.revoke_grant(grant.id))
  assert_true(restored.userinfo(next_access) is Err(_))
  assert_true(
    restored.refresh(next_refresh, "demo-web")
    is Err({ error: "invalid_grant", .. }),
  )
  assert_true(
    restored.introspect(next_access, "demo-web") is { "active": False, .. },
  )
}

///|
test "consent grant ownership expiry and revocation also protect outstanding code tickets" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let grant = engine.new_grant("demo-user", "demo-web").unwrap()
  grant.add_oidc_scope("openid profile")
  engine.save_grant(grant).unwrap() |> ignore
  let id = engine.begin(valid_request(), "browser").unwrap()
  let wrong = engine.interaction_finished(
    id,
    "browser",
    InteractionResult::oidc(
      login=Some(InteractionLogin::new("demo-user-2")),
      consent=Some(InteractionConsent::new(grant_id=Some(grant.id))),
    ),
  )
  assert_true(wrong is Err({ error: "invalid_request", .. }))
  let completed = engine
    .interaction_finished(
      id,
      "browser",
      InteractionResult::oidc(
        login=Some(InteractionLogin::new("demo-user")),
        consent=Some(InteractionConsent::new(grant_id=Some(grant.id))),
      ),
      merge_with_last_submission=false,
    )
    .unwrap()
  let ticket = engine.consume(completed.parameter("code").unwrap()).unwrap()
  assert_true(engine.revoke_grant(grant.id))
  assert_true(
    engine.redeem(ticket, "demo-web", valid_request().redirect_uri, verifier)
    is Err({ error: "invalid_grant", .. }),
  )
  let expiring = engine.new_grant("demo-user", "demo-web").unwrap()
  engine.save_grant(expiring).unwrap() |> ignore
  now.val = expiring.expires
  assert_true(engine.consent_grant(expiring.id) is None)
}

///|
test "malformed snapshot cannot partially install a grant or session" {
  let original = test_engine(Ref(1000L))
  let grant = original.new_grant("demo-user", "demo-web").unwrap()
  original.save_grant(grant).unwrap() |> ignore
  original.open_session("demo-user") |> ignore
  guard original.snapshot() is Object(fields) else { fail("snapshot") }
  fields["consents"] = Json::array([Json::string("malformed")])
  let restored = test_engine(Ref(1000L))
  assert_true(restored.restore(Json::object(fields)) is Err(_))
  assert_true(restored.consent_grant(grant.id) is None)
  assert_eq(restored.store.count("session"), 0)
}

///|
test "a saved interaction resumes after restart with its browser binding result and complete request" {
  let now = Ref(1000L)
  let original = test_engine(now)
  let request = {
    ..valid_request(),
    response_mode: Some("form_post"),
    state: Some("preserved-state"),
  }
  let id = original.begin(request, "browser").unwrap()
  original
  .interaction_result(
    id,
    "browser",
    InteractionResult::oidc(
      login=Some(
        InteractionLogin::new("demo-user", remember=false, ts=Some(900L)),
      ),
    ),
  )
  .unwrap()
  |> ignore
  let restored = test_engine(now)
  restored.restore(original.snapshot()).unwrap()
  assert_true(restored.interaction_details(id, "wrong-browser") is Err(_))
  assert_eq(
    restored.interaction_details(id, "browser").unwrap().state,
    Some("preserved-state"),
  )
  let completed = restored
    .interaction_finished_with_session(id, "browser", InteractionResult::oidc())
    .unwrap()
  assert_eq(completed.response.mode, "form_post")
  assert_eq(completed.response.parameter("state"), Some("preserved-state"))
  assert_true(completed.session.unwrap().transient)
  assert_true(restored.interaction_details(id, "browser") is Err(_))
}
