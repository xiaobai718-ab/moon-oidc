///|
fn iat_provider(
  mode : RegistrationInitialAccessMode,
  policy_names : Array[String],
  policy_impls : Array[RegistrationPolicy],
) -> Provider {
  match
    Features::new(
      registration=Some(true),
      registration_initial_access_token=Some(mode),
      registration_policies=Some(policy_names),
    ) {
    Ok(features) =>
      match
        Provider::new(
          "https://id.example.com",
          [],
          features~,
          registration_policies=policy_impls,
        ) {
        Ok(provider) => provider
        Err(error) => abort(error.message())
      }
    Err(reason) => abort(reason)
  }
}

///|
fn iat_engine(
  provider : Provider,
  now : Ref[Int64],
  store~ : Store = memory_store(),
) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "iat-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    store~,
  )
}

///|
test "initial access token model saves, finds, expires, persists and destroys" {
  let now = Ref(1000L)
  let events : Array[Json] = []
  let provider = iat_provider(
    RegistrationInitialAccessAdapterBacked,
    ["empty-policy"],
    [{ name: "empty-policy", apply: (_, _) => Ok(()), }],
  )
  ignore(
    provider.on("initial_access_token.saved", payload => events.push(payload)),
  )
  let engine = iat_engine(provider, now)
  let saved = match
    engine.save_initial_access_token(
      policies=Some(["empty-policy"]),
      ttl=Some(30L),
    ) {
    Ok(token) => token
    Err(reason) => fail(reason)
  }
  assert_eq(saved.token, "iat-1")
  assert_eq(saved.policies, Some(["empty-policy"]))
  assert_eq(saved.expires, 1030L)
  assert_eq(events.length(), 1)
  guard events[0] is { "policies": Array(items), "jti": String(jti), .. } else {
    fail("saved event lacks payload")
  }
  assert_eq(jti, "iat-1")
  assert_eq(items.length(), 1)
  match engine.find_initial_access_token("iat-1") {
    Ok(Some(found)) => {
      assert_eq(found.token, "iat-1")
      assert_eq(found.policies, Some(["empty-policy"]))
    }
    _ => fail("expected saved initial access token to be found")
  }
  // Expired tokens are not returned unless expiration is explicitly ignored.
  now.val = 1030L
  assert_true(engine.find_initial_access_token("iat-1") is Ok(None))
  match engine.find_initial_access_token("iat-1", ignore_expiration=true) {
    Ok(Some(found)) => assert_eq(found.token, "iat-1")
    _ => fail("ignore_expiration should return the expired token")
  }
  // Persist across a restart: the token record is part of the snapshot.
  now.val = 1010L
  let snapshot = engine.snapshot()
  let restored_provider = iat_provider(
    RegistrationInitialAccessAdapterBacked,
    ["empty-policy"],
    [{ name: "empty-policy", apply: (_, _) => Ok(()), }],
  )
  let restored_now = Ref(1010L)
  let restored = iat_engine(restored_provider, restored_now)
  match restored.restore(snapshot) {
    Ok(_) => ()
    Err(reason) => fail(reason)
  }
  match restored.find_initial_access_token("iat-1") {
    Ok(Some(found)) => assert_eq(found.policies, Some(["empty-policy"]))
    _ => fail("restored initial access token missing")
  }
  assert_true(restored.destroy_initial_access_token("iat-1"))
  assert_true(
    restored.find_initial_access_token("iat-1", ignore_expiration=true)
    is Ok(None),
  )
  assert_false(restored.destroy_initial_access_token("iat-1"))
}

///|
test "initial access token validates policies on save and find" {
  let now = Ref(1000L)
  let provider = iat_provider(
    RegistrationInitialAccessAdapterBacked,
    ["empty-policy"],
    [{ name: "empty-policy", apply: (_, _) => Ok(()), }],
  )
  let engine = iat_engine(provider, now)
  assert_true(
    engine.save_initial_access_token(policies=Some([]))
    is Err("policies must not be empty"),
  )
  assert_true(
    engine.save_initial_access_token(policies=Some(["missing"]))
    is Err("policy missing not configured"),
  )
  // A policy listed in features but without a host implementation is not
  // configured either.
  let missing_impl = iat_provider(
    RegistrationInitialAccessAdapterBacked,
    ["empty-policy"],
    [],
  )
  let missing_engine = iat_engine(missing_impl, now)
  assert_true(
    missing_engine.save_initial_access_token(policies=Some(["empty-policy"]))
    is Err("policy empty-policy not configured"),
  )
  // A record whose policies field was tampered with fails on find with the
  // upstream validatePolicies messages.
  let store = memory_store()
  let tampered_engine = iat_engine(provider, now, store~)
  let base : Map[String, Json] = {
    "jti": Json::string("tampered"),
    "kind": Json::string("InitialAccessToken"),
    "iat": Json::number(1000.0),
    "exp": Json::number(2000.0),
  }
  let check = (policies : Json?, expected : String) => {
    let fields = base.copy()
    match policies {
      Some(value) => fields["policies"] = value
      None => ()
    }
    (store.put)(store_key("initial_access", "tampered"), Json::object(fields))
    match tampered_engine.find_initial_access_token("tampered") {
      Err(reason) => assert_eq(reason, expected)
      _ => fail("expected policy validation error: " + expected)
    }
  }
  check(Some(Json::null()), "policies must be an array")
  check(Some(Json::array([])), "policies must not be empty")
  check(Some(Json::array([Json::null()])), "policies must be strings")
  check(
    Some(Json::array([Json::string("other")])),
    "policy other not configured",
  )
  // An expired token is simply absent before policies are validated.
  let expired_fields = base.copy()
  expired_fields["exp"] = Json::number(500.0)
  expired_fields["policies"] = Json::null()
  (store.put)(
    store_key("initial_access", "tampered"),
    Json::object(expired_fields),
  )
  assert_true(tampered_engine.find_initial_access_token("tampered") is Ok(None))
}

///|
test "registration feature config parses initialAccessToken and policies" {
  let config = (features : String) => {
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"features\": {\"registration\": " +
      features +
      "}, \"clients\": [], \"users\": []}",
      None,
    )
  }
  let adapter = match
    config(
      "{\"enabled\": true, \"initialAccessToken\": true, \"policies\": {\"empty-policy\": true}}",
    ) {
    Ok(app) => app
    Err(error) => fail(error.message())
  }
  assert_true(
    adapter.provider().features().registration_initial_access_token()
    is RegistrationInitialAccessAdapterBacked,
  )
  assert_eq(adapter.provider().features().registration_policies(), [
    "empty-policy",
  ])
  let static_config = match
    config("{\"enabled\": true, \"initialAccessToken\": \"registry-secret\"}") {
    Ok(app) => app
    Err(error) => fail(error.message())
  }
  assert_true(
    static_config.provider().features().registration_initial_access_token()
    is RegistrationInitialAccessStatic("registry-secret"),
  )
  assert_eq(static_config.provider().features().registration_policies(), [])
  // Policies require the registration feature and an initial access token.
  assert_true(
    config("{\"enabled\": true, \"policies\": {\"foo\": true}}")
    is Err(
      InvalidConfig(
        "registration policies are only available in conjunction with adapter-backed initial access tokens",
      ),
    ),
  )
  assert_true(
    config("{\"enabled\": true, \"initialAccessToken\": 5}")
    is Err(InvalidConfig(_)),
  )
  assert_true(
    config("{\"enabled\": true, \"policies\": []}") is Err(InvalidConfig(_)),
  )
  // The legacy boolean form still parses and leaves the endpoint open.
  let open = match config("true") {
    Ok(app) => app
    Err(error) => fail(error.message())
  }
  assert_true(
    open.provider().features().registration_initial_access_token()
    is RegistrationInitialAccessDisabled,
  )
}
