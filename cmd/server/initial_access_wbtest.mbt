///|
fn test_registration_provider(
  mode : @oidc.RegistrationInitialAccessMode,
  policy_names : Array[String],
  policy_impls : Array[@oidc.RegistrationPolicy],
) -> @oidc.Provider {
  let features = match
    @oidc.Features::new(
      registration=Some(true),
      registration_initial_access_token=Some(mode),
      registration_policies=Some(policy_names),
    ) {
    Ok(features) => features
    Err(reason) => abort(reason)
  }
  match
    @oidc.Provider::new(
      "https://id.example.com",
      [],
      features~,
      registration_policies=policy_impls,
    ) {
    Ok(provider) => provider
    Err(error) => abort(error.message())
  }
}

///|
fn test_registration_engine(
  provider : @oidc.Provider,
  now : Ref[Int64],
  store~ : @oidc.Store = @oidc.memory_store(),
) -> @oidc.AuthorizationServer {
  let accounts = match @oidc.AccountStore::new([]) {
    Ok(accounts) => accounts
    Err(error) => abort(error.message())
  }
  let count = Ref(0)
  @oidc.AuthorizationServer::new(
    provider,
    accounts~,
    clock=() => now.val,
    random=() => {
      count.val += 1
      "iat-cmd-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    store~,
  )
}

///|
async test "registration gate enforces static and adapter-backed initial access tokens" {
  let now = Ref(1000L)
  let static_provider = test_registration_provider(
    @oidc.RegistrationInitialAccessStatic("registry-secret"),
    [],
    [],
  )
  let static_engine = test_registration_engine(static_provider, now)
  match
    registration_authorization_header(
      static_provider, static_engine, "Bearer registry-secret",
    ) {
    Ok((policies, token)) => {
      assert_eq(policies, [])
      assert_eq(token, Some("registry-secret"))
    }
    Err(_) => fail("expected static initial access token to be accepted")
  }
  assert_true(
    registration_authorization_header(
      static_provider, static_engine, "Bearer wrong",
    )
    is Err((401, "invalid initial access token value")),
  )
  assert_true(
    registration_authorization_header(static_provider, static_engine, "")
    is Err((401, "invalid initial access token value")),
  )
  let adapter_provider = test_registration_provider(
    @oidc.RegistrationInitialAccessAdapterBacked,
    ["empty-policy"],
    [{ name: "empty-policy", apply: (_, _) => Ok(()), }],
  )
  let adapter_engine = test_registration_engine(adapter_provider, now)
  let saved = match
    adapter_engine.save_initial_access_token(policies=Some(["empty-policy"])) {
    Ok(token) => token
    Err(reason) => fail(reason)
  }
  match
    registration_authorization_header(
      adapter_provider,
      adapter_engine,
      "Bearer " + saved.token,
    ) {
    Ok((policies, token)) => {
      assert_eq(policies, ["empty-policy"])
      assert_eq(token, Some(saved.token))
    }
    Err(_) =>
      fail("expected adapter-backed initial access token to be accepted")
  }
  assert_true(
    registration_authorization_header(
      adapter_provider, adapter_engine, "Bearer unknown",
    )
    is Err((401, "initial access token not found")),
  )
  assert_true(
    registration_authorization_header(adapter_provider, adapter_engine, "")
    is Err((401, "initial access token not found")),
  )
  // A token whose stored policies no longer resolve is a server error, not a
  // client authorization failure.
  let broken_features = @oidc.Features::new(
    registration=Some(true),
    registration_initial_access_token=Some(
      @oidc.RegistrationInitialAccessAdapterBacked,
    ),
    registration_policies=Some(["empty-policy"]),
  ).unwrap()
  let broken_provider = @oidc.Provider::new(
    "https://id.example.com",
    [],
    features=broken_features,
  ).unwrap()
  // Features still lists empty-policy, but no implementation was registered.
  let broken_store = @oidc.memory_store()
  let broken_engine = test_registration_engine(
    broken_provider,
    now,
    store=broken_store,
  )
  (broken_store.put)(@oidc.store_key("initial_access", "stuck"), {
    "jti": Json::string("stuck"),
    "kind": Json::string("InitialAccessToken"),
    "iat": Json::number(1000.0),
    "exp": Json::number(2000.0),
    "policies": Json::array([Json::string("empty-policy")]),
  })
  assert_true(
    registration_authorization_header(
      broken_provider, broken_engine, "Bearer stuck",
    )
    is Err((500, "policy empty-policy not configured")),
  )
  ignore(broken_features)
}

///|
async test "registration policies rewrite, reject, override RAT policies and report config errors" {
  let provider = test_registration_provider(
    @oidc.RegistrationInitialAccessAdapterBacked,
    ["set-default", "force", "reject", "set-rat"],
    [
      {
        name: "set-default",
        apply: (_, fields) => {
          if !fields.contains("id_token_signed_response_alg") {
            fields["id_token_signed_response_alg"] = Json::string("HS256")
          }
          Ok(())
        },
      },
      {
        name: "force",
        apply: (_, fields) => {
          fields["id_token_signed_response_alg"] = Json::string("HS256")
          Ok(())
        },
      },
      { name: "reject", apply: (_, _) => Err("foo"), },
      {
        name: "set-rat",
        apply: (context, _) => {
          context.registration_access_token_policies = Some(["empty-policy"])
          Ok(())
        },
      },
    ],
  )
  let fields : Map[String, Json] = Map([])
  match
    run_registration_policies(
      provider,
      "https://id.example.com",
      "client-1",
      Some("token-1"),
      ["set-default"],
      fields,
    ) {
    Ok(RegistrationPolicyApplied(None)) =>
      assert_eq(
        fields.get("id_token_signed_response_alg"),
        Some(Json::string("HS256")),
      )
    _ => fail("expected set-default policy to run")
  }
  let fields : Map[String, Json] = {
    "id_token_signed_response_alg": Json::string("PS256"),
  }
  match
    run_registration_policies(
      provider,
      "https://id.example.com",
      "client-1",
      None,
      ["force"],
      fields,
    ) {
    Ok(RegistrationPolicyApplied(None)) =>
      assert_eq(
        fields.get("id_token_signed_response_alg"),
        Some(Json::string("HS256")),
      )
    _ => fail("expected force policy to rewrite the property")
  }
  match
    run_registration_policies(
      provider,
      "https://id.example.com",
      "client-1",
      None,
      ["reject"],
      Map([]),
    ) {
    Ok(RegistrationPolicyRejected(reason)) => assert_eq(reason, "foo")
    _ => fail("expected policy rejection")
  }
  match
    run_registration_policies(
      provider,
      "https://id.example.com",
      "client-1",
      None,
      ["set-rat"],
      Map([]),
    ) {
    Ok(RegistrationPolicyApplied(Some(policies))) =>
      assert_eq(policies, ["empty-policy"])
    _ => fail("expected RAT policy override")
  }
  assert_true(
    run_registration_policies(
      provider,
      "https://id.example.com",
      "client-1",
      None,
      ["missing"],
      Map([]),
    )
    is Err("policy missing not configured"),
  )
}
